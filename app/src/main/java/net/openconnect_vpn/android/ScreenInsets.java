package net.openconnect_vpn.android;

import android.app.Activity;
import android.graphics.Insets;
import android.os.Build;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;

/** Keep fragment content clear of the framework action bar on edge-to-edge screens. */
final class ScreenInsets {
    static void install(Activity activity) {
        if (Build.VERSION.SDK_INT < 35) return;
        View content = activity.findViewById(android.R.id.content);
        ViewGroup parent = (ViewGroup) content.getParent();
        // Stacked tabs can appear after the VPN service binds, changing the bar height.
        content.getViewTreeObserver().addOnGlobalLayoutListener(() -> {
            WindowInsets window = content.getRootWindowInsets();
            if (window == null) return;
            Insets bars = window.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
            int top = bars.top;
            int bottom = parent.getHeight() - bars.bottom;
            for (int i = 0; i < parent.getChildCount(); i++) {
                View bar = parent.getChildAt(i);
                if (bar == content || bar.getVisibility() != View.VISIBLE || bar.getHeight() == 0)
                    continue;
                if (bar.getBottom() <= parent.getHeight() / 2)
                    top = Math.max(top, bar.getBottom());
                else if (bar.getTop() >= parent.getHeight() / 2)
                    bottom = Math.min(bottom, bar.getTop());
            }
            content.setPadding(Math.max(0, bars.left - content.getLeft()),
                    Math.max(0, top - content.getTop()),
                    Math.max(0, content.getRight() - parent.getWidth() + bars.right),
                    Math.max(0, content.getBottom() - bottom));
        });
    }
}

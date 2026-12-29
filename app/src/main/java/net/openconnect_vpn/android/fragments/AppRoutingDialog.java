package net.openconnect_vpn.android.fragments;

import android.app.AlertDialog;
import android.app.Dialog;
import android.app.DialogFragment;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.view.WindowManager;
import android.widget.ArrayAdapter;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.RadioGroup;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import net.openconnect_vpn.android.R;
import net.openconnect_vpn.android.core.AppRouting;
import net.openconnect_vpn.android.core.ProfileManager;

public final class AppRoutingDialog extends DialogFragment {
    private final Set<String> selected = new HashSet<>();
    private final Map<String, String> labels = new HashMap<>();
    private final ArrayList<String> visible = new ArrayList<>();
    private RadioGroup modes;
    private EditText search;
    private TextView count;
    private ListView apps;
    private ArrayAdapter<String> adapter;
    private boolean loaded;

    public static AppRoutingDialog create(String uuid) {
        AppRoutingDialog dialog = new AppRoutingDialog();
        Bundle args = new Bundle();
        args.putString("profile", uuid);
        dialog.setArguments(args);
        return dialog;
    }

    @Override public Dialog onCreateDialog(Bundle state) {
        Context ctx = getActivity();
        SharedPreferences prefs = ctx.getSharedPreferences(
                ProfileManager.getPrefsName(getArguments().getString("profile")), Context.MODE_PRIVATE);
        View view = getActivity().getLayoutInflater().inflate(R.layout.app_routing, null);
        modes = view.findViewById(R.id.route_mode);
        search = view.findViewById(R.id.route_search);
        apps = view.findViewById(R.id.route_apps);
        count = view.findViewById(R.id.route_count);
        adapter = new ArrayAdapter<>(ctx, android.R.layout.simple_list_item_multiple_choice);
        apps.setAdapter(adapter);
        selected.addAll(state == null ? AppRouting.packages(prefs) : state.getStringArrayList("selected"));
        String mode = state == null ? prefs.getString(AppRouting.MODE, AppRouting.ALL) : state.getString("mode");
        modes.check(AppRouting.ONLY.equals(mode) ? R.id.route_only :
                AppRouting.EXCEPT.equals(mode) ? R.id.route_except : R.id.route_all);
        apps.setOnItemClickListener((parent, row, position, id) -> {
            String pkg = visible.get(position);
            if (apps.isItemChecked(position)) selected.add(pkg);
            else selected.remove(pkg);
            updateCount();
        });
        modes.setOnCheckedChangeListener((group, id) -> refresh());
        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            public void onTextChanged(CharSequence s, int start, int before, int count) {}
            public void afterTextChanged(Editable s) { refresh(); }
        });
        PackageManager pm = ctx.getPackageManager();
        String self = ctx.getPackageName();
        new Thread(() -> {
            Map<String, String> found = new HashMap<>();
            Intent launch = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
            for (ResolveInfo app : pm.queryIntentActivities(launch, 0)) {
                String pkg = app.activityInfo.packageName;
                if (!self.equals(pkg)) found.put(pkg, app.loadLabel(pm).toString());
            }
            view.post(() -> {
                if (!isAdded() || getDialog() == null) return;
                labels.putAll(found);
                loaded = true;
                refresh();
            });
        }, "List VPN apps").start();
        return new AlertDialog.Builder(ctx).setTitle(R.string.app_routing).setView(view)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.route_save, (dialog, which) -> prefs.edit()
                        .putString(AppRouting.MODE, mode())
                        .putStringSet(AppRouting.APPS, new HashSet<>(selected)).apply())
                .create();
    }

    @Override public void onStart() {
        super.onStart();
        getDialog().getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
        refresh();
    }

    @Override public void onSaveInstanceState(Bundle out) {
        out.putStringArrayList("selected", new ArrayList<>(selected));
        out.putString("mode", mode());
        super.onSaveInstanceState(out);
    }

    private String mode() {
        int id = modes.getCheckedRadioButtonId();
        return id == R.id.route_only ? AppRouting.ONLY :
                id == R.id.route_except ? AppRouting.EXCEPT : AppRouting.ALL;
    }

    private void refresh() {
        boolean all = AppRouting.ALL.equals(mode());
        search.setVisibility(all ? View.GONE : View.VISIBLE);
        apps.setVisibility(all ? View.GONE : View.VISIBLE);
        apps.clearChoices();
        visible.clear();
        adapter.clear();
        String filter = search.getText().toString().trim().toLowerCase(Locale.ROOT);
        Set<String> packages = new HashSet<>(labels.keySet());
        packages.addAll(selected);
        for (String pkg : packages) {
            if (display(pkg).toLowerCase(Locale.ROOT).contains(filter)) visible.add(pkg);
        }
        Collections.sort(visible, (a, b) -> {
            int priority = Boolean.compare(selected.contains(b), selected.contains(a));
            return priority != 0 ? priority : display(a).compareToIgnoreCase(display(b));
        });
        adapter.setNotifyOnChange(false);
        for (String pkg : visible) adapter.add(display(pkg));
        adapter.notifyDataSetChanged();
        for (int i = 0; i < visible.size(); ++i) apps.setItemChecked(i, selected.contains(visible.get(i)));
        updateCount();
    }

    private String display(String pkg) {
        String name = labels.get(pkg);
        return (name == null ? getString(R.string.route_unavailable) : name) + "\n" + pkg;
    }

    private void updateCount() {
        boolean all = AppRouting.ALL.equals(mode());
        count.setText(all ? getString(R.string.route_all_hint) :
                loaded && visible.isEmpty() ? getString(R.string.route_empty) :
                getString(R.string.route_count, selected.size()));
        AlertDialog dialog = (AlertDialog)getDialog();
        if (dialog != null && dialog.getButton(AlertDialog.BUTTON_POSITIVE) != null)
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(
                    all || !Collections.disjoint(selected, labels.keySet()));
    }
}

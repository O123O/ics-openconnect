/*
 * Copyright (c) 2013, Kevin Cernekee
 * All rights reserved.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301,
 * USA.
 *
 * In addition, as a special exception, the copyright holders give
 * permission to link the code of portions of this program with the
 * OpenSSL library.
 */

package net.openconnect_vpn.android.fragments;

import java.util.HashMap;
import java.util.Map;

import net.openconnect_vpn.android.ConnectionEditorActivity;
import net.openconnect_vpn.android.R;
import net.openconnect_vpn.android.ShowTextPreference;
import net.openconnect_vpn.android.TokenImportActivity;
import net.openconnect_vpn.android.VpnProfile;
import net.openconnect_vpn.android.core.ProfileManager;
import net.openconnect_vpn.android.core.AppRouting;
import net.openconnect_vpn.android.core.GpSession;

import android.app.Dialog;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Environment;
import android.preference.EditTextPreference;
import android.preference.ListPreference;
import android.preference.Preference;
import android.preference.Preference.OnPreferenceClickListener;
import android.preference.PreferenceFragment;
import android.preference.PreferenceManager;
import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.SharedPreferences.OnSharedPreferenceChangeListener;
import android.view.KeyEvent;
import android.view.inputmethod.EditorInfo;
import android.widget.TextView;
import android.net.Uri;
import net.openconnect_vpn.android.core.DestinationRules;

public class ConnectionEditorFragment extends PreferenceFragment
		implements OnSharedPreferenceChangeListener {

	PreferenceManager mPrefs;
	VpnProfile mProfile;
	String mUUID;

    HashMap<String,Integer> fileSelectMap = new HashMap<String,Integer>();

    private final int IDX_TOKEN_STRING = 65536;
    private static final int REQUEST_LOCAL_NETWORK = 74;

    private boolean localNetworkAllowed() {
        return android.os.Build.VERSION.SDK_INT < 37 || getActivity().checkSelfPermission(
                android.Manifest.permission.ACCESS_LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED;
    }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(code, permissions, results);
        if (code != REQUEST_LOCAL_NETWORK || !isAdded()) return;
        if (localNetworkAllowed()) {
            ((android.preference.SwitchPreference)findPreference(DestinationRules.WIFI_MDNS)).setChecked(true);
        } else {
            android.widget.Toast.makeText(getActivity(), R.string.destination_wifi_mdns_permission,
                    android.widget.Toast.LENGTH_LONG).show();
        }
    }

	@Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        mProfile = ProfileManager.get(getArguments().getString("profileUUID"));
        mUUID = mProfile.getUUIDString();

        mPrefs = getPreferenceManager();
        mPrefs.setSharedPreferencesName(ProfileManager.getPrefsName(mUUID));
        mPrefs.setSharedPreferencesMode(Context.MODE_PRIVATE);

        // Load the preferences from an XML resource
        addPreferencesFromResource(R.xml.pref_openconnect);
        setClickListeners();
        findPreference(DestinationRules.ACTIVE).setEnabled(android.os.Build.VERSION.SDK_INT >= 33);
        findPreference(DestinationRules.WIFI_MDNS).setOnPreferenceChangeListener((pref, value) -> {
            if (!Boolean.TRUE.equals(value) || localNetworkAllowed()) return true;
            requestPermissions(new String[]{android.Manifest.permission.ACCESS_LOCAL_NETWORK}, REQUEST_LOCAL_NETWORK);
            return false;
        });
        findPreference(DestinationRules.LOCAL_HOSTS).setOnPreferenceChangeListener((pref, value) -> {
            if (DestinationRules.validLocalHosts((String)value)) return true;
            android.widget.Toast.makeText(getActivity(), R.string.destination_local_hosts_format,
                    android.widget.Toast.LENGTH_LONG).show();
            return false;
        });
        for (String key : new String[]{DestinationRules.DOMAINS, DestinationRules.NETWORKS}) {
            findPreference(key).setOnPreferenceChangeListener((pref, value) -> {
                boolean domains = DestinationRules.DOMAINS.equals(key);
                if (DestinationRules.valid(domains ? (String)value : "", domains ? "" : (String)value))
                    return true;
                android.widget.Toast.makeText(getActivity(), R.string.destination_invalid,
                        android.widget.Toast.LENGTH_LONG).show();
                return false;
            });
        }
        updateSplitControls(mPrefs.getSharedPreferences());
        findPreference("gp_clear").setOnPreferenceClickListener(pref -> {
            new GpSession(getActivity(), mProfile.mPrefs).clear();
            android.widget.Toast.makeText(getActivity(), R.string.gp_cleared,
                    android.widget.Toast.LENGTH_SHORT).show();
            return true;
        });
        findPreference("app_routing").setOnPreferenceClickListener(pref -> {
            AppRoutingDialog.create(mUUID).show(getFragmentManager(), "app_routing");
            return true;
        });

        // FIXME: populate the vpn_protocol list dynamically using mOC.getSupportedProtocols()
        // Preference = (ListPreference)mPrefs.findPreference("vpn_protocol");

        SharedPreferences sp = mPrefs.getSharedPreferences();
        for (Map.Entry<String,?> entry : sp.getAll().entrySet()) {
            updatePref(sp, entry.getKey());
        }
    }

    @Override
	public void onResume() {
        super.onResume();
        updateMdnsHint(mPrefs.getSharedPreferences());
        updatePref(mPrefs.getSharedPreferences(), AppRouting.MODE);
        updatePref(mPrefs.getSharedPreferences(), GpSession.HOURS);
        findPreference("gp_session").setEnabled("gp".equals(mProfile.mPrefs.getString("vpn_protocol", "")));
        getPreferenceScreen().getSharedPreferences()
                .registerOnSharedPreferenceChangeListener(this);
    }

    @Override
    public void onPause() {
        super.onPause();
        getPreferenceScreen().getSharedPreferences()
                .unregisterOnSharedPreferenceChangeListener(this);
    }

    private void updateMdnsHint(SharedPreferences sp) {
        findPreference(DestinationRules.WIFI_MDNS).setSummary(
                sp.getBoolean(DestinationRules.WIFI_MDNS, false) && !localNetworkAllowed()
                        ? R.string.destination_wifi_mdns_permission : R.string.destination_wifi_mdns_hint);
    }

    private void updateSplitControls(SharedPreferences sp) {
        boolean manual = !sp.getBoolean(DestinationRules.ACTIVE, false);
        findPreference("split_tunnel_mode").setEnabled(manual);
        findPreference("split_tunnel_networks").setEnabled(manual &&
                !"auto".equals(sp.getString("split_tunnel_mode", "auto")));
    }

    private void updatePref(SharedPreferences sp, String key) {
        if (DestinationRules.LOCAL_HOSTS.equals(key)) return;
        if (DestinationRules.WIFI_MDNS.equals(key)) updateMdnsHint(sp);
        if (DestinationRules.ACTIVE.equals(key) || "split_tunnel_mode".equals(key)) updateSplitControls(sp);
        if (AppRouting.MODE.equals(key) || AppRouting.APPS.equals(key)) {
            findPreference("app_routing").setSummary(AppRouting.summary(getActivity(), sp));
            return;
        }
        String value;
        try {
            value = sp.getString(key, "");
        } catch (ClassCastException e) {
            /* wasn't a string preference */
            return;
        }

        Preference pref = findPreference(key);
        if (pref != null) {
			if (pref instanceof ListPreference) {
				/* update all spinner prefs so the summary shows the current value */
				ListPreference lpref = (ListPreference)pref;
				lpref.setValue(value);
				pref.setSummary(lpref.getEntry());
			} else {
				/* for ShowTextPreference entries, hide the filename */
				if (fileSelectMap.containsKey(key) && !value.equals("")) {
					pref.setSummary(getString(R.string.stored));
				} else {
					pref.setSummary(value);
				}
			}
			if (pref instanceof EditTextPreference && !DestinationRules.DOMAINS.equals(key)
					&& !DestinationRules.NETWORKS.equals(key)) {
				final EditTextPreference etpref = (EditTextPreference)pref;
				etpref.getEditText().setOnEditorActionListener(new TextView.OnEditorActionListener() {
					@Override
					public boolean onEditorAction(TextView textView, int actionId, KeyEvent keyEvent) {
						if (actionId == EditorInfo.IME_ACTION_DONE ||
								(keyEvent != null &&
										keyEvent.getKeyCode() == KeyEvent.KEYCODE_ENTER &&
										keyEvent.getAction() == KeyEvent.ACTION_DOWN)) {
							etpref.onClick(etpref.getDialog(), Dialog.BUTTON_POSITIVE);
							etpref.getDialog().dismiss();
							return true;
						} else {
							return false;
						}
					}
				});
			}
        }

        /* disable_xml_post is only applicable to anyconnect */
        if (key.equals("vpn_protocol")) {
            findPreference("gp_session").setEnabled("gp".equals(value));
            pref = findPreference("disable_xml_post");
            if (pref != null) {
                pref.setEnabled(value.equals("anyconnect"));
            }
        }

        /* disable token_string item if the profile isn't using a software token */
        if (key.equals("software_token")) {
            pref = findPreference("token_string");
            if (pref != null) {
                pref.setEnabled(!value.equals("disabled"));
            }
        }

        if (key.equals("profile_name")) {
        	((ConnectionEditorActivity)getActivity()).setProfileName(value);
        }
    }

	public void onSharedPreferenceChanged(SharedPreferences sp, String key) {
		if ((GpSession.ENABLED.equals(key) && !sp.getBoolean(key, true)) ||
				"server_address".equals(key) || "vpn_protocol".equals(key) ||
				"reported_os".equals(key) || "sni".equals(key)) {
			new GpSession(getActivity(), sp).clear();
		}
		updatePref(sp, key);
	}

	private void setClickListeners() {
		for (int idx = 0; idx < ProfileManager.fileSelectKeys.length; idx++) {
			String key = ProfileManager.fileSelectKeys[idx];
			Preference p = findPreference(key);
			fileSelectMap.put(key, idx);

			/* Start up a FileSelect activity to import data from the filesystem */
			p.setOnPreferenceClickListener(new OnPreferenceClickListener() {
				@Override
				public boolean onPreferenceClick(Preference preference) {
					String key = preference.getKey();
					Integer idx = fileSelectMap.get(key);
					if (idx == null) {
						return false;
					}

					SharedPreferences sharedPrefs = getPreferenceScreen().getSharedPreferences();
					String value = sharedPrefs.getString(key, "");
					if (!value.isEmpty()) {
						ProfileManager.deleteFilePref(mProfile, key);
						((ShowTextPreference)preference).setText(null);
						updatePref(sharedPrefs, key);
					} else {
						Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
						intent.addCategory(Intent.CATEGORY_OPENABLE);
						intent.setType("*/*");

						startActivityForResult(intent, idx);
					}
					return false;
				}
			});
		}

		Preference p = findPreference("token_string");
		/* The TokenImport activity will set the token_string preference for us */
		p.setOnPreferenceClickListener(new OnPreferenceClickListener() {
			@Override
			public boolean onPreferenceClick(Preference preference) {
				Intent intent = new Intent(getActivity(), TokenImportActivity.class);
				intent.putExtra(TokenImportActivity.EXTRA_UUID, mUUID);
				startActivityForResult(intent, IDX_TOKEN_STRING);
				return false;
			}
		});

		p = findPreference("delete_profile");
		// don't show delete preference when not on a tv
		if(getActivity().getPackageManager().hasSystemFeature(PackageManager.FEATURE_LEANBACK)) {
			p.setOnPreferenceClickListener(new OnPreferenceClickListener() {
				@Override
				public boolean onPreferenceClick(Preference preference) {
					((ConnectionEditorActivity)getActivity()).askProfileRemoval();
					return false;
				}
			});
		} else {
			getPreferenceScreen().removePreference(p);
		}
	}

	@Override
	public void onActivityResult(int idx, int resultCode, Intent data) {
		super.onActivityResult(idx, resultCode, data);

		if (resultCode != Activity.RESULT_OK) {
			return;
		}

		SharedPreferences prefs = mPrefs.getSharedPreferences();
		if (idx >= IDX_TOKEN_STRING) {
			updatePref(prefs, "token_string");
			updatePref(prefs, "software_token");
		} else {
			Uri path = data.getData();
			String key = ProfileManager.fileSelectKeys[idx];
			ShowTextPreference p = (ShowTextPreference)findPreference(key);
			String new_path = ProfileManager.storeFilePref(mProfile, key, path);
			p.setText(new_path);
			updatePref(prefs, key);
		}
	}
}

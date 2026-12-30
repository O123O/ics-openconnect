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

package net.openconnect_vpn.android.core;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.NetworkInfo;
import android.net.NetworkInfo.State;
import android.os.Handler;
import android.util.Log;

public class DeviceStateReceiver extends BroadcastReceiver {

	public static final String TAG = "OpenConnect";

	public static final String PREF_CHANGED = "net.openconnect_vpn.android.PREF_CHANGED";

    private OpenVPNManagement mManagement;

    private SharedPreferences mPrefs;
    private boolean mPauseOnScreenOff;
    private boolean mNetchangeReconnect;
    private final boolean automatic;

    private boolean mScreenOff;
    private boolean mNetworkOff;
    private Runnable networkChange;
    private int mNetworkType = -1;
    private ConnectivityManager.NetworkCallback callback;
    private Network uplink;
    private boolean mKeepaliveActive;
    private boolean mPaused;

    public DeviceStateReceiver(OpenVPNManagement management, SharedPreferences prefs, boolean automatic) {
        this.automatic = automatic;
        mManagement = management;
        mPrefs = prefs;
        readPrefs();
    }

    private void readPrefs() {
        mPauseOnScreenOff = mPrefs.getBoolean("screenoff", false);
        mNetchangeReconnect = mPrefs.getBoolean("netchangereconnect", true);
    }

    private void updatePauseState() {
    	boolean pause = false;
    	if (mPauseOnScreenOff && mScreenOff && !mKeepaliveActive) {
    		pause = true;
    	}
    	if (mNetworkOff) {
    		pause = true;
    	}
    	if (pause && !mPaused) {
    		Log.i(TAG, "pausing: mScreenOff=" + mScreenOff + " mNetworkOff=" + mNetworkOff);
    		mManagement.pause();
    	} else if (!pause && mPaused) {
    		Log.i(TAG, "resuming: mScreenOff=" + mScreenOff + " mNetworkOff=" + mNetworkOff);
    		mManagement.resume();
    	}
    	mPaused = pause;
    }

    @Override
    public void onReceive(Context context, Intent intent) {
    	String s = intent.getAction();

    	if (PREF_CHANGED.equals(s)) {
    		mManagement.prefChanged();
    		readPrefs();
            if (callback == null) networkStateChange(context);
    	} else if (ConnectivityManager.CONNECTIVITY_ACTION.equals(s)) {
            if (callback == null) networkStateChange(context);
        } else if (Intent.ACTION_SCREEN_OFF.equals(s)) {
        	mScreenOff = true;
        } else if (Intent.ACTION_SCREEN_ON.equals(s)) {
        	mScreenOff = false;
        }
        updatePauseState();
    }

    // A VPN can remain Android's default network across a handoff. Watch
    // the underlying network identity, including Wi-Fi to Wi-Fi transitions.
    @androidx.annotation.RequiresApi(31)
    void watchUplink(ConnectivityManager manager, Handler handler) {
        callback = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network network) {
                if (this == callback) available(network);
            }

            @Override public void onLost(Network network) {
                if (this == callback) lost(network);
            }
        };
        manager.registerBestMatchingNetworkCallback(new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build(), callback, handler);
    }

    void stopWatching(ConnectivityManager manager) {
        if (callback != null) {
            ConnectivityManager.NetworkCallback previous = callback;
            callback = null;
            manager.unregisterNetworkCallback(previous);
        }
    }

    void available(Network network) {
        if (network.equals(uplink) && networkAvailable()) return;
        boolean recovered = !networkAvailable();
        if (uplink != null && automatic && (recovered || mNetchangeReconnect))
            mManagement.reconnect(network);
        uplink = network;
        setNetworkAvailable(true);
        updatePauseState();
    }

    void lost(Network network) {
        if (!network.equals(uplink) || !networkAvailable()) return;
        setNetworkAvailable(false);
        updatePauseState();
    }

    private void networkStateChange(Context context) {
        ConnectivityManager conn = (ConnectivityManager)
                context.getSystemService(Context.CONNECTIVITY_SERVICE);
        NetworkInfo networkInfo = conn.getActiveNetworkInfo();

        if (networkInfo == null || networkInfo.getState() != State.CONNECTED) {
            setNetworkAvailable(false);
        } else {
            int networkType = networkInfo.getType();
            if (mNetworkType != -1 && mNetworkType != networkType &&
                    automatic && !mPaused && mNetchangeReconnect) {
                Log.i(TAG, "reconnecting due to network type change");
                mManagement.reconnect(null);
            }
            mNetworkType = networkType;
            setNetworkAvailable(true);
        }
    }

    void onNetworkChange(Runnable listener) {
        networkChange = listener;
    }

    void setNetworkAvailable(boolean available) {
        if (available == networkAvailable()) return;
        mNetworkOff = !available;
        if (!available) {
            if (automatic) mManagement.networkLost();
            else mManagement.stopVPN();
        }
        if (networkChange != null) networkChange.run();
    }

    boolean networkAvailable() {
        return !mNetworkOff;
    }

    public void setKeepalive(boolean active) {
        if (mKeepaliveActive == active) return;
    	mKeepaliveActive = active;
    	updatePauseState();
    }
}

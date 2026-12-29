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

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;
import android.os.PowerManager;
import android.util.Log;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.DatagramPacket;
import java.net.InetAddress;
import java.util.Random;

public class KeepAlive extends BroadcastReceiver {

	public static final String TAG = "OpenConnect";

	public static final String ACTION_KEEPALIVE_ALARM = "net.openconnect_vpn.android.KEEPALIVE_ALARM";

	private volatile boolean mConnectionActive;
	private volatile DatagramSocket inFlight;

	private PendingIntent mPendingIntent;

	private PowerManager.WakeLock mWakeLock;

	private Handler mWorkerHandler;
	private Handler mMainHandler;

	private String mDNSServer;
	private int mBaseDelayMs;
	private DeviceStateReceiver mDeviceStateReceiver;

	static final String DNS_HOST = "www.google.com";

	public KeepAlive(int seconds, String DNSServer, DeviceStateReceiver deviceStateReceiver) {
		mBaseDelayMs = seconds * 1000;
		mDNSServer = DNSServer;
		mDeviceStateReceiver = deviceStateReceiver;
	}

	/** One per VPN session. Configuration and network transitions run on the main thread. */
	static final class Controller implements AutoCloseable {
		private final Context context;
		private final DeviceStateReceiver device;
		private String resolver;
		private int seconds;
		private KeepAlive worker;

		Controller(Context context, DeviceStateReceiver device) {
			this.context = context;
			this.device = device;
			device.onNetworkChange(this::sync);
		}

		void configure(String resolver, int idleTimeout) {
			this.resolver = resolver;
			seconds = intervalSeconds(idleTimeout);
			sync();
		}

		KeepAlive current() { return worker; }

		@android.annotation.SuppressLint("UnspecifiedRegisterReceiverFlag")
		private void sync() {
			boolean enabled = resolver != null && device.networkAvailable();
			if (worker != null) {
				if (enabled && worker.matches(seconds, resolver)) return;
				worker.stop(context);
				context.unregisterReceiver(worker);
				worker = null;
			}
			if (!enabled) return;
			IntentFilter filter = new IntentFilter(ACTION_KEEPALIVE_ALARM);
			KeepAlive next = new KeepAlive(seconds, resolver, device);
			if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU)
				context.registerReceiver(next, filter, Context.RECEIVER_NOT_EXPORTED);
			else
				context.registerReceiver(next, filter);
			worker = next;
			worker.start(context);
		}

		@Override public void close() {
			device.onNetworkChange(null);
			resolver = null;
			sync();
		}
	}

	static int intervalSeconds(int idleTimeout) {
		// Allow time for retries before the gateway expires an idle session.
		if (idleTimeout < 60 || idleTimeout > 7200) idleTimeout = 1800;
		return idleTimeout * 4 / 10;
	}

	boolean matches(int seconds, String server) {
		return mBaseDelayMs == seconds * 1000 && mDNSServer.equals(server);
	}

	// Bypass the resolver so we know we're never getting a cached result, contacting
	// the wrong server, using an incorrect timeout, etc.
	private byte[] buildDNSQuery(byte transID[], String hostname) {
		byte prefix[] = {
				0x01, 0x00,				// Flags: standard query, recursion desired
				0x00, 0x01,				// Questions: 1
				0x00, 0x00,				// Answer RRs: 0
				0x00, 0x00,				// Authority RRs: 0
				0x00, 0x00,				// Additional RRs: 0
		};
		byte suffix[] = {
				0x00, 0x01,				// Type: A
				0x00, 0x01,				// Class: IN
		};

		byte name[] = new byte[hostname.length() + 2];
		int i = 0;
		for (String s : hostname.split("\\.")) {
			name[i++] = (byte)s.length();
			for (int j = 0; j < s.length(); j++) {
				name[i++] = (byte)s.charAt(j);
			}
		}

		byte q[] = new byte[transID.length + prefix.length + name.length + suffix.length];

		System.arraycopy(transID, 0, q, 0, transID.length);
		System.arraycopy(prefix, 0, q, transID.length, prefix.length);
		System.arraycopy(name, 0, q, transID.length + prefix.length, name.length);
		System.arraycopy(suffix, 0, q, transID.length + prefix.length + name.length, suffix.length);

		return q;
	}

	private DatagramSocket openSocket() {
		DatagramSocket sock = null;
		try {
			sock = new DatagramSocket();
			sock.connect(InetAddress.getByName(mDNSServer), 53);
		} catch (Exception e) {
			if (sock != null) sock.close();
			Log.e(TAG, "KeepAlive: unexpected socket exception", e);
			return null;
		}
		return sock;
	}

	private byte[] receiveDNSResponse(DatagramSocket sock, int timeoutMs) {
		byte data[] = new byte[1024];
		DatagramPacket p = new DatagramPacket(data, 1024);
		try {
			sock.setSoTimeout(timeoutMs);
			sock.receive(p);
		} catch (IOException e) {
			return null;
		}
		return data;
	}

	boolean sendDNSQuery(DatagramSocket sock) {
		byte transID[] = new byte[2];
		Random r = new Random();
		transID[0] = (byte)r.nextInt(256);
		transID[1] = (byte)r.nextInt(256);

		byte q[] = buildDNSQuery(transID, DNS_HOST);
		try {
			sock.send(new DatagramPacket(q, q.length));
		} catch (IOException e) {
			Log.w(TAG, "KeepAlive: error sending DNS request", e);
			return false;
		}

		int timeoutMs = 10000;
		boolean gotResponse = false;

		while (true) {
			byte data[] = receiveDNSResponse(sock, timeoutMs);
			if (data == null) {
				break;
			}
			gotResponse = true;
			if (data[0] == transID[0] && data[1] == transID[1]) {
				Log.d(TAG, "KeepAlive: good reply from server");
				return true;
			}
			// lower timeout and see if there are any more packets waiting
			timeoutMs = 100;
		}

		if (gotResponse) {
			Log.w(TAG, "KeepAlive: got reply with bad transaction ID");
		} else {
			Log.i(TAG, "KeepAlive: no reply was received");
		}
		return false;
	}

	private void handleKeepAlive(final Context context) {
		mPendingIntent = null;
		if (!mConnectionActive) {
			return;
		}

		if (!mDeviceStateReceiver.networkAvailable()) return;

		// One 10-second DNS timeout plus a small scheduling margin.
		mWakeLock.acquire(15000);
		mDeviceStateReceiver.setKeepalive(true);
		mWorkerHandler.post(() -> {
			boolean success = false;
			try (DatagramSocket socket = openSocket()) {
				inFlight = socket;
				if (mConnectionActive && socket != null) success = sendDNSQuery(socket);
			} finally {
				inFlight = null;
				int delay = success ? mBaseDelayMs : mBaseDelayMs / 2;
				mMainHandler.post(() -> {
					// A stopped worker must not reschedule a new session's alarm.
					if (!mConnectionActive) return;
					mDeviceStateReceiver.setKeepalive(false);
					if (mWakeLock.isHeld()) mWakeLock.release();
					scheduleNext(context, delay);
				});
			}
		});
	}

	@Override
	public void onReceive(Context context, Intent intent) {
		String action = intent.getAction();

		if (action.equals(ACTION_KEEPALIVE_ALARM)) {
			handleKeepAlive(context);
		}
	}

	void scheduleNext(Context context, int delayMs) {
		Intent intent = new Intent(ACTION_KEEPALIVE_ALARM).setPackage(context.getPackageName());
		mPendingIntent = PendingIntent.getBroadcast(context, 0, intent,
				PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

		AlarmManager am = (AlarmManager)context.getSystemService(Context.ALARM_SERVICE);
		am.set(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + delayMs, mPendingIntent);
	}

	public void start(Context context) {
		if (mBaseDelayMs == 0) {
			return;
		}

		HandlerThread t = new HandlerThread("KeepAlive");
		t.start();
		mWorkerHandler = new Handler(t.getLooper());
		mMainHandler = new Handler();

		PowerManager pm = (PowerManager)context.getSystemService(Context.POWER_SERVICE);
		mWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "OpenConnect: KeepAlive");

		mWakeLock.setReferenceCounted(false);
		mConnectionActive = true;
		scheduleNext(context, mBaseDelayMs);
	}

	public void stop(Context context) {
		mConnectionActive = false;
		mDeviceStateReceiver.setKeepalive(false);
		if (mPendingIntent != null) {
			AlarmManager am = (AlarmManager)context.getSystemService(Context.ALARM_SERVICE);
			am.cancel(mPendingIntent);
			mPendingIntent = null;
		}
		DatagramSocket socket = inFlight;
		if (socket != null) socket.close();
		if (mWorkerHandler != null) mWorkerHandler.getLooper().quit();
		if (mWakeLock != null && mWakeLock.isHeld()) mWakeLock.release();
	}
}

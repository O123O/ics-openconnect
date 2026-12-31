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

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.InetAddress;
import java.security.MessageDigest;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Formatter;
import java.util.HashMap;
import java.util.Locale;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.os.ParcelFileDescriptor;
import android.preference.PreferenceManager;
import android.util.Base64;

import org.infradead.libopenconnect.LibOpenConnect;
import org.xbill.DNS.Name;

import net.openconnect_vpn.android.AuthFormHandler;
import net.openconnect_vpn.android.R;
import net.openconnect_vpn.android.VpnProfile;

public class OpenConnectManagementThread implements Runnable, OpenVPNManagement {

	public static final String TAG = "OpenConnect";

	// Keep these in sync with the "connection_states" string array
	public static final int STATE_AUTHENTICATING = 1;
	public static final int STATE_USER_PROMPT = 2;
	public static final int STATE_AUTHENTICATED = 3;
	public static final int STATE_CONNECTING = 4;
	public static final int STATE_CONNECTED = 5;
	public static final int STATE_DISCONNECTED = 6;
	public static final int STATE_RECONNECTING = 7;

	private Context mContext;
	private VpnProfile mProfile;
	private OpenVpnService mOpenVPNService;
	private SharedPreferences mPrefs;
	private SharedPreferences mAppPrefs;
	private String mFilesDir;
	private String mCacheDir;
	private String mServerAddr;

	private LibOpenConnect mOC;
	private ParcelFileDescriptor tunnel;
	private AppRouting appRouting;
	private volatile DestinationRules destinations;

	DnsHistory dnsHistory() {
		DestinationRules current = destinations;
		return current == null ? null : current.history;
	}
	private SplitDns phoneDns;
	private int tunnelMtu;
	private LibOpenConnect.IPInfo connectionInfo;
	private boolean mAuthgroupSet = false;
	private String mLastFormDigest;
	private HashMap<String,Boolean> mAcceptedCerts = new HashMap<String,Boolean>();
	private HashMap<String,Boolean> mRejectedCerts = new HashMap<String,Boolean>();
	private boolean mAuthDone = false;

	private final Object mMainloopLock = new Object();
	private final GpRetryWindow retries = new GpRetryWindow();
	private boolean retryTimedOut, routeRestoreFailed;
	private final Handler timer = new Handler(Looper.getMainLooper());
	private final Runnable expireRetries = () -> {
		synchronized (mMainloopLock) {
			if (retryExpired()) stopVPN();
		}
	};

	private boolean mRequestPause;
	private volatile boolean mRequestDisconnect;
	private GpHandoff handoff;
	private boolean gatewayActive, recovering, betweenLoops, refreshPeer;

	private boolean cachedAttempt, certificateException;


    public OpenConnectManagementThread(Context context, VpnProfile profile, OpenVpnService openVpnService) {
    	mContext = context;
		mProfile = profile;
		mOpenVPNService = openVpnService;
		mPrefs = mProfile.mPrefs;
		mAppPrefs = PreferenceManager.getDefaultSharedPreferences(mContext);
	}

    private String getStringPref(final String key) {
    	return mPrefs.getString(key, "");
    }

    private boolean getBoolPref(final String key) {
    	return mPrefs.getBoolean(key, false);
    }

    private void putStringPref(final String key, String value) {
    	mPrefs.edit().putString(key, value).apply();
    }

    private String formatTime(long in) {
    	if (in <= 0) {
    		return "NEVER";
    	}
    	DateFormat df = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT, Locale.US);
    	return df.format(in);
    }

    private void updateStatPref(final String key) {
    	long count = mPrefs.getLong(key, 0) + 1;
    	long now = System.currentTimeMillis();
    	long first = mPrefs.getLong(key + "_first", now);

    	SharedPreferences.Editor ed = mPrefs.edit();
    	ed.putLong(key, count);
    	ed.putLong(key + "_first", first);
    	ed.putLong(key + "_prev", now);
    	ed.apply();
    }

    private void logOneStat(final String key) {
    	long count = mPrefs.getLong(key, 0);
    	long first = mPrefs.getLong(key + "_first", 0);
    	long prev = mPrefs.getLong(key + "_prev", 0);

    	log("STAT: " + key + "=" + count + "; first=" + formatTime(first) + "; prev=" + formatTime(prev));
    }

    private void logStats() {
    	logOneStat("attempt");
    	logOneStat("connect");
    	logOneStat("cancel");
    }

    private void log(String msg) {
    	mOpenVPNService.log(VPNLog.LEVEL_INFO, msg);
    }

    private boolean isCertAccepted(String hash) {
    	if (mAcceptedCerts.containsKey(hash) ||
    			getStringPref("ACCEPTED-CERT-" + hash).equals("true")) {
    		return true;
    	}
    	return false;
    }

    private void acceptCert(String hash, boolean save) {
		mAcceptedCerts.put(hash, true);
		if (save) {
			putStringPref("ACCEPTED-CERT-" + hash, "true");
		}
    }

	private volatile SamlDialog saml;

	private class AndroidOC extends LibOpenConnect {
		// Called by the libopenconnect JNI bridge on the VPN thread.
		public String[] onGlobalProtectLogin(String request, String server) {
			SamlDialog login = new SamlDialog(mPrefs, request, server);
			synchronized (mMainloopLock) {
				if (mRequestDisconnect) return null;
				saml = login;
			}
			setState(STATE_USER_PROMPT);
			try {
				return (String[])mOpenVPNService.promptUser(login);
			} finally {
				saml = null;
				setState(STATE_AUTHENTICATING);
			}
		}

		AndroidOC() {
			super();
		}

		AndroidOC(String userAgent) {
			super(userAgent);
		}

		private String getPeerCertSHA1() {
			MessageDigest md;
			try {
				md = MessageDigest.getInstance("SHA-1");
			} catch (Exception e) {
				// if this ever actually happens, the NPE will generate a crash report
				log("getPeerCertSHA1: could not initialize MessageDigest");
				return null;
			}

			md.reset();
			md.update(getPeerCertDER());

			Formatter f = new Formatter();
			for (byte b : md.digest()) {
				f.format("%02X", b);
			}

			String ret = f.toString();
			f.close();
			return ret;
		}

		public int onValidatePeerCert(String reason) {
			log("CALLBACK: onValidatePeerCert");
			certificateException = true;
			if (cachedAttempt) return -1;

			// This can be called repeatedly on the same (re)connection attempt
			String hash = getPeerCertSHA1().toLowerCase(Locale.US);
			if (isCertAccepted(hash)) {
				return 0;
			}
			if (mRejectedCerts.containsKey(hash)) {
				return -1;
			}
			if (mAuthDone) {
				log("AUTH: certificate mismatch on existing connection");
				return -1;
			}

			Integer response = (Integer)mOpenVPNService.promptUser(
					new CertWarningDialog(mPrefs, getHostname(), hash, reason));

			if (response != CertWarningDialog.RESULT_NO) {
				acceptCert(hash, response == CertWarningDialog.RESULT_ALWAYS);
				return 0;
			} else {
				log("AUTH: user rejected bad certificate");

				// these aren't cached in the profile, but the library can call
				// onValidatePeerCert() multiple times if it's retrying with and without
				// XML POST enabled
				mRejectedCerts.put(hash, true);
				return -1;
			}
		}

		public int onWriteNewConfig(byte[] buf) {
			log("CALLBACK: onWriteNewConfig");
			return 0;
		}

		public int onProcessAuthForm(LibOpenConnect.AuthForm authForm) {
			log("CALLBACK: onProcessAuthForm");
			if (authForm.error != null) {
				log("AUTH: error '" + authForm.error + "'");
			}
			if (authForm.message != null) {
				log("AUTH: message '" + authForm.message + "'");
			}

			setState(STATE_USER_PROMPT);
			AuthFormHandler h = new AuthFormHandler(mPrefs, authForm, mAuthgroupSet, mLastFormDigest);

			Integer response = (Integer)mOpenVPNService.promptUser(h);
			if (response == OC_FORM_RESULT_OK) {
				setState(STATE_AUTHENTICATING);
				mLastFormDigest = h.getFormDigest();
			} else if (response == OC_FORM_RESULT_NEWGROUP) {
				log("AUTH: requesting authgroup change " +
						(mAuthgroupSet ? "(interactive)" : "(non-interactive)"));
				mAuthgroupSet = true;
			} else {
				log("AUTH: form result is " + response);
			}
			return response;
		}

		// The native TUN loop is paused in this callback. Replace its descriptor
		// before passing the DNS answer to the resolver, keeping GP authenticated.
		private long lastWarning = -60000;

		public int onDnsPacket(byte[] packet, int udp, boolean incoming) {
			try {
				int action = destinations.inspect(packet, udp, incoming, SystemClock.elapsedRealtime(), phoneDns);
				if (packet == null || action == DestinationRules.REBUILD) destinations.armExpiry(this);
				if (action != DestinationRules.REBUILD) return action;
				if (replaceTunnel()) return DestinationRules.DELIVER;
			} catch (DestinationRules.CapacityExceeded full) {
				long now = SystemClock.elapsedRealtime();
				if (now - lastWarning >= 60000) {
					lastWarning = now;
					timer.post(() -> android.widget.Toast.makeText(mContext, R.string.destination_limit,
							android.widget.Toast.LENGTH_LONG).show());
				}
				return DestinationRules.DROP;
			} catch (Exception failure) {
				log("Destination route update failed (" + failure.getClass().getSimpleName() + ")");
			}
			if (!mRequestDisconnect) timer.post(() -> android.widget.Toast.makeText(mContext,
					R.string.destination_failed, android.widget.Toast.LENGTH_LONG).show());
			return DestinationRules.STOP;
		}

		private boolean replaceTunnel() throws Exception {
			VpnService.Builder next = mOpenVPNService.getVpnServiceBuilder();
			if (mRequestDisconnect || !appRouting.apply(mContext.getPackageManager(), next))
				return false;
			routedResolver = configureTunnel(next, connectionInfo);
			ParcelFileDescriptor replacement = next.establish();
			if (replacement == null) return false;
			ParcelFileDescriptor previous = tunnel;
			tunnel = replacement;
			if (Build.VERSION.SDK_INT >= 33 && phoneDns != null) phoneDns.attach(replacement, tunnelMtu);
			try {
				return setupTunFD(replacement.getFd()) == 0;
			} finally {
				previous.close();
			}
		}

		// Apply address and MTU changes before native onReconnected marks
		// the transport ready, including ESP resumes without a new login.
		public boolean onRebindTunnel() {
			if (mRequestDisconnect) return false;
			if (Build.VERSION.SDK_INT >= 33 && phoneDns != null) phoneDns.addressChanged();
			return refreshRoutes(true);
		}

		private boolean refreshRoutes(boolean rebind) {
			try {
				LibOpenConnect.IPInfo ip = getIPInfo();
				LibOpenConnect.IPInfo old = connectionInfo;
				boolean policyChanged = destinations != null && destinations.policyChanged(old, ip);
				if (rebind || ip.MTU != old.MTU || !Objects.equals(ip.addr, old.addr)
						|| !Objects.equals(ip.addr6, old.addr6) || !Objects.equals(ip.netmask, old.netmask)
						|| !Objects.equals(ip.netmask6, old.netmask6) || !Objects.equals(ip.domain, old.domain)
						|| !ip.DNS.equals(old.DNS) || !ip.splitIncludes.equals(old.splitIncludes)
						|| !ip.splitExcludes.equals(old.splitExcludes) || policyChanged) {
					if (destinations != null) {
						destinations = destinations.refreshed(ip, SystemClock.elapsedRealtime());
						destinations.armExpiry(this);
						if (policyChanged) logExclusions();
					}
					connectionInfo = ip;
					int oldMtu = tunnelMtu;
					if (!replaceTunnel()) return false;
					if (oldMtu != tunnelMtu)
						log("Updated tunnel MTU from " + oldMtu + " to " + tunnelMtu);
					else if (rebind)
						log("Rebuilt tunnel for new VPN client address");
				}
				// Only publish after the transport is established.
				if (!rebind) publishIPInfo();
				return true;
			} catch (Exception failed) {
				log("Could not update VPN routing after reconnect");
				return false;
			}
		}

		// Called before each native TCP reconnect, including the first.
		public boolean onRetryAllowed() {
			synchronized (mMainloopLock) {
				if (mRequestDisconnect || !startRetryTimer()) return false;
				markRecovering();
				return true;
			}
		}

		// Called on the VPN thread after a failed native attempt and retry sleep.
		// Return true to close both transports and re-enter resumeTransport().
		public boolean onRefreshPeer() {
			synchronized (mMainloopLock) {
				long now = SystemClock.elapsedRealtime();
				if (handoff == null || !recovering || mRequestPause || mRequestDisconnect ||
						retryExpired() || !handoff.retryDue(now)) return false;
				refreshPeer = true;
				return true;
			}
		}

		@Override public void onReconnected() {
			synchronized (mMainloopLock) {
				if (retryExpired()) stopVPN();
				if (mRequestPause || refreshPeer || mRequestDisconnect) return;
				resetRetryTimer();
			}
			if (!mRequestDisconnect && !refreshRoutes(false)) {
				synchronized (mMainloopLock) {
					if (!mRequestDisconnect) {
						routeRestoreFailed = true;
						stopVPN();
					}
				}
			}
			synchronized (mMainloopLock) {
				if (!mRequestDisconnect && !mRequestPause && !refreshPeer && recovering) {
					recovering = false;
					setState(STATE_CONNECTED);
					log("VPN transport restored");
				}
			}
		}

		public void onProgress(int level, String msg) {
			mOpenVPNService.log(level, "LIB: " + msg.trim());
		}

		public void onProtectSocket(int fd) {
			if (mOpenVPNService.protect(fd) != true) {
				log("Error protecting fd " + fd);
			}
		}

		public void onStatsUpdate(LibOpenConnect.VPNStats stats) {
			mOpenVPNService.setStats(stats);
		}
	}

	@Override
	public void run() {
		logStats();

		try {
			if (!runVPN()) log("VPN terminated with errors");
		} catch (RuntimeException e) {
			log("VPN setup failed (" + e.getClass().getSimpleName() + ")");
		} finally {
			synchronized (mMainloopLock) {
				if (gatewayActive && (retryTimedOut || routeRestoreFailed || !mRequestDisconnect)) {
					log(retryTimedOut ? "Automatic reconnect timed out" : "VPN transport ended unexpectedly");
					mOpenVPNService.recordTransportLoss(this, retryTimedOut);
				}
				gatewayActive = false;
				setState(STATE_DISCONNECTED);
				resetRetryTimer();
				if (mOC != null) mOC.destroy();
				mOC = null;
			}
			UserDialog.clearDeferredPrefs();
			mOpenVPNService.threadDone(this);
		}
	}

	private synchronized void setState(int state) {
		mOpenVPNService.setConnectionState(this, state);
	}

	/* if the wrapper script starts with "#!/path/to/nonexistent/file", use /system/bin/sh instead */
	private boolean rewriteShell(String s) {
		Matcher m = Pattern.compile("^#![ \\t]*(/\\S+)[ \\t\\n]").matcher(s);
		if (!m.find()) {
			return false;
		}

		File f = new File(m.group(1));
		if (f.exists()) {
			return false;
		}
		return true;
	}

	private byte[] decodeBase64(String in)
			throws IllegalArgumentException {
		// android.util.Base64.Decoder.process() only validates the padding, so it
		// cannot be relied upon to distinguish real base64 from e.g. a PEM cert string
		if (!in.matches("^[A-Za-z0-9+/=\\n]+$")) {
			throw new IllegalArgumentException("invalid chars");
		}
		return Base64.decode(in, Base64.DEFAULT);
	}

	private boolean setExecutable(String path) throws IOException {
		File f = new File(path);
		if (!f.exists()) {
			log("PREF: file does not exist");
			return false;
		}
		if (!f.setExecutable(true)) {
			throw new IOException();
		}
		return true;
	}

	private int writeCertOrScript(String path, String prefData, boolean isExecutable)
			throws IOException {
		FileOutputStream fos = new FileOutputStream(path);
		Writer writer = new BufferedWriter(new OutputStreamWriter(fos, "utf-8"));

		if (isExecutable && rewriteShell(prefData)) {
			writer.write("#!/system/bin/sh\n");
		}
		writer.write(prefData);
		writer.close();

		if (isExecutable) {
			setExecutable(path);
		}

		return prefData.length();
	}

	private int inlineToTempFile(String path, String prefData, boolean isExecutable)
			throws IOException {
		byte data[] = null;
		int bytes = 0;

		try {
			FileOutputStream fos = new FileOutputStream(path);
			data = decodeBase64(prefData);
			bytes = data.length;

			try {
				/* Allow reuse of standard x86 Linux CSD scripts */
				if (isExecutable && rewriteShell(new String(data))) {
					fos.write("#!/system/bin/sh\n".getBytes());
				}
			} catch (Exception e) {
				/* in case we're trying to pattern-match a binary blob */
			}
			fos.write(data);
			fos.close();

			if (isExecutable) {
				setExecutable(path);
			}
		} catch (IllegalArgumentException e) {
			/* legacy profiles didn't use base64 encoding */
			bytes = writeCertOrScript(path, prefData, isExecutable);
		} catch (IOException e) {
			return -1;
		}
		return bytes;
	}

	private String prefToTempFile(String prefName, boolean isExecutable) throws IOException {
		String prefData = getStringPref(prefName);
		String path = mCacheDir + File.separator + prefName + ".tmp";

		if (prefData.equals("")) {
			return null;
		}
		if (prefData.startsWith(VpnProfile.INLINE_TAG)) {
			int bytes = inlineToTempFile(path, prefData.substring(10), isExecutable);
			if (bytes < 0) {
				log("PREF: I/O exception writing " + prefName);
				return null;
			} else {
				log("PREF: wrote out " + path + " (" + bytes + ")");
			}
		} else {
			String srcPath;

			log("PREF: using existing file " + prefData);
			if (prefData.startsWith("/")) {
				srcPath = prefData;
			} else {
				srcPath = ProfileManager.getCertPath() + prefData;
			}

			if (isExecutable) {
				/* Make sure that "#!/system/bin/sh" gets prepended to CSD scripts, if needed */
				String contents = AssetExtractor.readStringFromFile(srcPath);
				if (contents == null) {
					return null;
				}
				int bytes = writeCertOrScript(path, contents, true);
				if (bytes < 0) {
					log("PREF: I/O exception writing " + prefName);
					return null;
				} else {
					log("PREF: wrote out " + path + " (" + bytes + ")");
				}
			} else {
				path = srcPath;
			}
		}
		return path;
	}

	static int heartbeatSeconds(SharedPreferences prefs) {
		if (prefs.getBoolean("dpd_override", false)) {
			try {
				int seconds = Integer.parseInt(prefs.getString("dpd_value", "").trim());
				if (seconds > 0 && seconds <= Integer.MAX_VALUE / 1000) return seconds;
			} catch (NumberFormatException invalid) {
				// A blank or malformed override leaves the profile default in effect.
			}
		}
		return "gp".equals(prefs.getString("vpn_protocol", "")) &&
				prefs.getBoolean("gp_battery", false) ? 30 : 0;
	}

	private boolean setPreferences() {
		updateLogLevel();
		String s;
		int ret = 0;

		s = getStringPref("vpn_protocol");
		if (s != null && s.length() > 0)
			ret = mOC.setProtocol(s);
		if (ret < 0) {
			log("Error " + ret + " setting VPN protocol to " + s);
			return false;
		}

		try {
			String PATH = System.getenv("PATH");

			if (!PATH.startsWith(mFilesDir)) {
				PATH = mFilesDir + ":" + PATH;
			}
			s = prefToTempFile("custom_csd_wrapper", true);
			if (s == null) {
				s = "gp".equals(mOC.getProtocol()) ? "builtin:android" :
						mFilesDir + File.separator + "android_csd_" + mOC.getProtocol() + ".sh";
			}
			mOC.setCSDWrapper(s, mCacheDir, PATH);

			s = prefToTempFile("ca_certificate", false);
			if (s != null) {
				mOC.setCAFile(s);
			}

			s = prefToTempFile("user_certificate", false);
			String key = prefToTempFile("private_key", false);
			if (s != null) {
				if (key == null) {
					// assume the file contains the cert + key
					mOC.setClientCert(s, s);
				} else {
					mOC.setClientCert(s, key);
				}
			}
		} catch (IOException e) {
			log("Error writing temporary file");
			return false;
		}

		mServerAddr = getStringPref("server_address");
		mOC.setXMLPost(!getBoolPref("disable_xml_post"));
		mOC.setPFS(getBoolPref("require_pfs"));

		String os = getStringPref("reported_os");
		mOC.setReportedOS(os);
		if ("gp".equals(mOC.getProtocol())) {
			// A profile-scoped identifier avoids sharing hardware IDs across gateways.
			mOC.setMobileInfo(android.os.Build.VERSION.RELEASE, "android", mProfile.getUUIDString());
		} else if (os.equals("android") || os.equals("apple-ios")) {
			// if ocserv sees the X-AnyConnect-Identifier-* "mobile headers" it
			// will use the mobile-idle-timeout instead of idle-timeout
			mOC.setMobileInfo("1.0", os, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
		}

		int dpd = heartbeatSeconds(mPrefs);
		if (dpd > 0) mOC.setDPD(dpd);

		s = getStringPref("software_token");
		String token = getStringPref("token_string");

		if (s.equals("securid")) {
			ret = mOC.setTokenMode(LibOpenConnect.OC_TOKEN_MODE_STOKEN, token);
		} else if (s.equals("totp")) {
			ret = mOC.setTokenMode(LibOpenConnect.OC_TOKEN_MODE_TOTP, token);
		}
		if (ret < 0) {
			log("Error " + ret + " setting token string");
			return false;
		}

		if (!getBoolPref("use_dtls"))
				mOC.disableDTLS();

		String sni = getStringPref("sni");
		if (!sni.isEmpty()) {
			mOC.setSNI(sni);
		}

		return true;
	}

	private void updateLogLevel() {
		int level = mAppPrefs.getBoolean("trace_log", false) ? LibOpenConnect.PRG_TRACE : LibOpenConnect.PRG_DEBUG;
		synchronized (mMainloopLock) {
			if (mOC != null) mOC.setLogLevel(level);
		}
	}

	private boolean getSubnetPref(ArrayList<String> subnets) {
		for (String s : getStringPref("split_tunnel_networks").split("[,\\s]+")) {
			if (s.equals("")) {
				continue;
			}
			subnets.add(s);
		}
		if (subnets.isEmpty()) {
			log("ROUTE: split tunnel list is empty; check your VPN settings");
			return false;
		}
		return true;
	}

	private void addDefaultRoutes(VpnService.Builder b, LibOpenConnect.IPInfo ip, ArrayList<String> subnets) {
		boolean ip4def = true, ip6def = true;

		for (String s : subnets) {
			if (s.contains(":")) {
				ip6def = false;
			} else {
				ip4def = false;
			}
		}

		if (ip4def && ip.addr != null) {
			b.addRoute("0.0.0.0", 0);
			log("ROUTE: 0.0.0.0/0");
		}

		if (ip6def && (ip.addr6 != null || ip.netmask6 != null)) {
			b.addRoute("::", 0);
			log("ROUTE: ::/0");
		}
	}

	private void addSubnetRoutes(VpnService.Builder b, LibOpenConnect.IPInfo ip, ArrayList<String> subnets) {
		for (String s : subnets) {
			s = s.trim();
			try {
				if (s.contains(":")) {
					String ss[] = s.split("/");
					if (ss.length == 1) {
						b.addRoute(ss[0], 128);
					} else {
						b.addRoute(ss[0], Integer.parseInt(ss[1]));
					}
					log("ROUTE: " + s);
				} else {
					CIDRIP cdr;
					if (!s.contains("/")) {
						cdr = new CIDRIP(s + "/32");
					} else {
						cdr = new CIDRIP(s);
					}
					b.addRoute(cdr.mIp, cdr.len);
					log("ROUTE: " + cdr.mIp + "/" + cdr.len);
				}
			} catch (Exception e) {
				log("ROUTE: skipping invalid route '" + s + "'");
			}
		}
	}

	private boolean splitDnsEnabled;
	private String routedResolver;

	private void publishIPInfo() {
		String resolver = appRouting.includes(mContext.getPackageName()) ? routedResolver : null;
		mOpenVPNService.setIPInfo(this, connectionInfo, mOC.getHostname(), mOC.getIdleTimeout(), resolver);
	}

	private void logExclusions() {
		if (destinations.skippedExclusions > 0)
			log("Skipped " + destinations.skippedExclusions + " unsupported gateway domain exclusions");
	}

	// Return only a DNS server that was successfully routed by this builder.
	String configureTunnel(VpnService.Builder b, LibOpenConnect.IPInfo ip) {
		CIDRIP cdr;
		int minMtu = 576;

		/* IP + MTU */

		if (ip.addr != null) {
			cdr = ip.netmask == null ? new CIDRIP(ip.addr, 32) : new CIDRIP(ip.addr, ip.netmask);
			b.addAddress(cdr.mIp, cdr.len);
		}
		String ipv6 = ip.netmask6 != null && ip.netmask6.contains("/") ? ip.netmask6 : ip.addr6;
		if (ipv6 != null) {
			String[] parts = ipv6.split("/");
			int prefix = parts.length == 2 ? Integer.parseInt(parts[1]) : 128;
			b.addAddress(parts[0], prefix);
			minMtu = 1280;
		}

		tunnelMtu = Math.max(ip.MTU, minMtu);
		b.setMtu(tunnelMtu);
		if (tunnel == null) log("MTU: " + tunnelMtu + (ip.MTU < minMtu ? " (forced)" : ""));

		/* routing */

		ArrayList<String> subnets = new ArrayList<String>(), dns = ip.DNS;
		String domain = ip.domain;

		String resolver = null;
		if (destinations != null) {
			destinations.apply(b);
			resolver = destinations.keepaliveResolver(splitDnsEnabled);
			dns = new ArrayList<>();
		} else if (getStringPref("split_tunnel_mode").equals("on_vpn_dns")) {
			getSubnetPref(subnets);
		} else if (getStringPref("split_tunnel_mode").equals("on_uplink_dns")) {
			getSubnetPref(subnets);
			dns = new ArrayList<String>();
			domain = null;
		} else {
			subnets = ip.splitIncludes;
			addDefaultRoutes(b, ip, subnets);
			if (android.os.Build.VERSION.SDK_INT >= 33) {
				for (String excluded : ip.splitExcludes) {
					String cidr = excluded.trim();
					if (!cidr.contains("/")) cidr += cidr.contains(":") ? "/128" : "/32";
					if (!cidr.contains(":")) cidr = new CIDRIP(cidr).toString();
					String[] parts = cidr.split("/");
					b.excludeRoute(new android.net.IpPrefix(android.net.InetAddresses.parseNumericAddress(parts[0]),
							Integer.parseInt(parts[1])));
				}
			}
		}
		addSubnetRoutes(b, ip, subnets);

		/* DNS */

		for (String s : dns) {
			s = s.trim();
			try {
				b.addDnsServer(s);
				b.addRoute(s, s.contains(":") ? 128 : 32);
				if (resolver == null && (s.contains(":") ? ipv6 != null : ip.addr != null))
					resolver = s;
			} catch (Exception e) {
				log("DNS: skipping invalid server '" + s + "'");
			}
		}
		if (domain != null) {
			for (String suffix : domain.trim().split("\\s+"))
				if (!suffix.isEmpty() && (!splitDnsEnabled || destinations.allowsSearchSuffix(suffix)))
					b.addSearchDomain(suffix);
		}
		return resolver;
	}

	private void errorAlert(String message) {
		mOpenVPNService.promptUser(new ErrorDialog(mPrefs,
				mContext.getString(R.string.error_connection_failed),
				message));
	}

	private void errorAlert() {
		// general (unspecified) connection failure
		errorAlert(mContext.getString(R.string.error_cant_connect, mOC.getHostname()));
	}

	private void extractBinaries() {
		if (!AssetExtractor.extractAll(mContext)) {
			log("Error extracting assets");
		}

		// curl wrapper script:
		// <= ICS: always use run_pie
		// >  ICS: never use run_pie
		try {
			String curl_bin = mFilesDir + "/curl-bin";
			writeCertOrScript(mFilesDir + "/curl",
				"#!/system/bin/sh\nexec " + curl_bin + " \"$@\"\n", true);
		} catch (IOException e) {
			// mkdir won't throw an exception
			log("Error writing curl wrapper scripts");
		}
	}

	private boolean runVPN() {
		updateStatPref("attempt");

		mFilesDir = mContext.getFilesDir().getPath();
		mCacheDir = mContext.getCacheDir().getPath();
		extractBinaries();

		String userAgent = getBoolPref("reported_user_agent_override")
			? getStringPref("reported_user_agent") : null;

		setState(STATE_CONNECTING);
		synchronized (mMainloopLock) {
			if (userAgent != null)
				mOC = new AndroidOC(userAgent);
			else
				mOC = new AndroidOC();
		}

		VpnService.Builder b = mOpenVPNService.getVpnServiceBuilder();
		appRouting = new AppRouting(mPrefs);
		if (!appRouting.apply(mContext.getPackageManager(), b)) {
			setState(STATE_USER_PROMPT);
			errorAlert(mContext.getString(R.string.route_invalid));
			return false;
		}

		boolean gp = "gp".equals(getStringPref("vpn_protocol"));
		boolean automatic = !gp || mPrefs.getBoolean(GpSession.AUTO, true);
		GpSession session = gp && mPrefs.getBoolean(GpSession.ENABLED, true)
				? new GpSession(mContext, mPrefs) : null;
		GpSession.Ticket ticket = session == null ? null : session.read(System.currentTimeMillis());
		String[] issued = new String[3];
		int ret;
		for (;;) {
			if (mRequestDisconnect || !setPreferences()) return false;
			cachedAttempt = ticket != null;
			boolean direct = cachedAttempt && !ticket.gateway.isEmpty();
			if (mOC.parseURL(direct ? ticket.gateway : mServerAddr) != 0) {
				errorAlert(mContext.getString(R.string.error_invalid_hostname, mServerAddr));
				return false;
			}
			if (cachedAttempt) log("Trying saved GlobalProtect sign-in");
			ret = session == null ? mOC.obtainCookie() :
					GpSession.authenticate(mOC, cachedAttempt ? ticket.fields : null, direct, issued);
			if (!cachedAttempt || mRequestDisconnect) break;
			if (!GpSession.rejected(ret) && !certificateException) break;

			// Never carry a rejected gateway's state into the new portal login.
			log("Saved sign-in unavailable. Starting a fresh login.");
			session.clear();
			session = new GpSession(mContext, mPrefs);
			ticket = null;
			certificateException = false;
			synchronized (mMainloopLock) {
				if (mRequestDisconnect) return false;
				mOC.destroy();
				mOC = userAgent == null ? new AndroidOC() : new AndroidOC(userAgent);
			}
		}
		if (mRequestDisconnect) return false;
		if (ret < 0) {
			// don't pop up an alert if the user rejected the server cert
			if (mRejectedCerts.isEmpty() && !mRequestDisconnect) {
				log("Error obtaining cookie");
				errorAlert();
			} else {
				updateStatPref("cancel");
			}
			return false;
		} else if (ret > 0) {
			log("User canceled auth dialog");
			updateStatPref("cancel");
			return false;
		}

		mAuthDone = true;
		UserDialog.writeDeferredPrefs();
		setState(STATE_AUTHENTICATED);
		if (mOC.makeCSTPConnection() != 0) {
			if (!mRequestDisconnect) {
				log("Error establishing CSTP connection");
				errorAlert();
			}
			return false;
		}

		connectionInfo = mOC.getIPInfo();
		Map<Name, InetAddress> localHosts = null;
		if (mPrefs.getBoolean(DestinationRules.ACTIVE, false)) {
			try {
				if (Build.VERSION.SDK_INT < 33) throw new IllegalArgumentException();
				destinations = new DestinationRules(getStringPref(DestinationRules.DOMAINS),
						getStringPref(DestinationRules.NETWORKS), connectionInfo,
						mPrefs.getBoolean(DestinationRules.EXCLUSIONS, false),
						mPrefs.getBoolean(DestinationRules.BLOCK_FALLBACK, false),
						mPrefs.getBoolean(DestinationRules.VIRTUAL_DNS, false));
				logExclusions();
				splitDnsEnabled = mPrefs.getBoolean(DestinationRules.SPLIT_DNS, false);
				if (splitDnsEnabled && getBoolPref(DestinationRules.WIFI_MDNS))
					localHosts = WifiMdns.parseHosts(getStringPref(DestinationRules.LOCAL_HOSTS));
			} catch (IllegalArgumentException invalid) {
				errorAlert(mContext.getString(R.string.destination_error));
				return false;
			}
		}
		try {
			routedResolver = configureTunnel(b, connectionInfo);
			tunnel = b.establish();
		} catch (Exception e) {
			log("Exception during establish(): " + e.getLocalizedMessage());
			errorAlert("Could not configure Android VPN. See the connection log.");
			return false;
		}

		try {
			if (tunnel == null || mOC.setupTunFD(tunnel.getFd()) != 0) {
				log("Error setting up tunnel fd");
				errorAlert();
				return false;
			}
			if (session != null && !certificateException && !mRequestDisconnect) {
				String gateway = GpSession.gateway(mOC.getDNSName(), mOC.getPort());
				if (session.save(gateway, issued, System.currentTimeMillis(), ticket))
					log("Saved GlobalProtect sign-in for reconnect");
				else if (issued[0] == null)
					log("No reusable portal ticket available");
			}
			java.util.Arrays.fill(issued, null);
			if (ticket != null) java.util.Arrays.fill(ticket.fields, null);
			publishIPInfo();
			synchronized (mMainloopLock) {
				gatewayActive = gp && automatic;
				setState(STATE_CONNECTED);
			}
			updateStatPref("connect");

			if(getBoolPref("use_dtls"))
				mOC.setupDTLS(60);

			if (gp && automatic) GpSession.watchRetries(mOC);
			if (destinations != null) {
				if (splitDnsEnabled) {
					phoneDns = new SplitDns(mContext, localHosts);
					phoneDns.attach(tunnel, tunnelMtu);
				}
				destinations.startWatching(mOC, splitDnsEnabled);
			}
			while (true) {
				if (mOC.mainloop(automatic ? GpRetryWindow.SECONDS : -1, LibOpenConnect.RECONNECT_INTERVAL_MIN) < 0) {
					break;
				}
				if (!resumeTransport()) return false;
			}

		} finally {
			if (phoneDns != null) phoneDns.close();
			if (tunnel != null) {
				try { tunnel.close(); } catch (IOException ignored) {}
				tunnel = null;
			}
		}
		return true;
	}

	// Called only on the VPN thread after native pause closed both sockets.
	private boolean resumeTransport() {
		synchronized (mMainloopLock) { betweenLoops = true; }
		while (true) {
			GpHandoff current;
			InetAddress peer;
			synchronized (mMainloopLock) {
				while (mRequestPause && !mRequestDisconnect) {
					try {
						mMainloopLock.wait();
					} catch (InterruptedException ignored) {}
				}
				if (mRequestDisconnect || !refreshPeer || Build.VERSION.SDK_INT < 31) {
					betweenLoops = false;
					return true;
				}
				if (!startRetryTimer()) {
					stopVPN();
					betweenLoops = false;
					return true;
				}
				markRecovering();
				current = handoff;
				peer = current.next();
			}
			String hostname = peer == null ? mOC.getDNSName() : null;
			List<InetAddress> answers = peer == null ? GpHandoff.resolve(current.network, hostname) : null;
			synchronized (mMainloopLock) {
				if (mRequestDisconnect) {
					betweenLoops = false;
					return true;
				}
				if (current != handoff || mRequestPause) continue;
				if (answers != null && current.retryInitialLookup(hostname, answers)) {
					// Release the lock and recheck cancellation and the current network.
					try {
						mMainloopLock.wait(350);
					} catch (InterruptedException ignored) {}
					continue;
				}
				if (answers != null)
					peer = current.accept(answers, mOC.getHostname(), SystemClock.elapsedRealtime());
				betweenLoops = false;
				refreshPeer = false;
				if (peer == null) {
					log("Gateway lookup unavailable after network change, retaining previous address");
				} else {
					if (GpSession.updatePeer(mOC, peer.getAddress()) != 0) {
						log("Could not update gateway address after network change");
						return false;
					}
					log("Refreshed gateway on new network (IPv" + (peer.getAddress().length == 4 ? 4 : 6) + ")");
				}
				return true;
			}
		}
	}

	// Called with mMainloopLock held. Keep a single deadline across fast handoffs.
	private void markRecovering() {
		if (gatewayActive && !recovering && !mRequestDisconnect) {
			recovering = true;
			setState(STATE_RECONNECTING);
		}
	}

	@Override public void reconnect(Network network) {
		synchronized (mMainloopLock) {
			if (mOC == null || mRequestDisconnect) return;
			if (network != null) {
				if (!gatewayActive) return;
				handoff = new GpHandoff(network);
				refreshPeer = true;
				// Screen-off pause is intentional. An actual outage already
				// started its deadline in networkLost(), which stays in force.
				if (mRequestPause) return;
				if (!startRetryTimer()) {
					stopVPN();
					return;
				}
				markRecovering();
			}
			log("RECONNECT");
			if (!mRequestPause && !betweenLoops) mOC.pause();
		}
	}

	// Guarded by mMainloopLock. A native retry can encounter the deadline
	// before the delayed handler runs. Keep that reason across stopVPN().
	private boolean retryExpired() {
		if (!retries.expired()) return false;
		if (!mRequestDisconnect) retryTimedOut = true;
		return true;
	}

	private boolean startRetryTimer() {
		long remaining = retries.remaining();
		if (remaining == 0) {
			if (!mRequestDisconnect) retryTimedOut = true;
			return false;
		}
		timer.removeCallbacks(expireRetries);
		timer.postDelayed(expireRetries, remaining);
		return true;
	}

	private void resetRetryTimer() {
		handoff = null;
		refreshPeer = false;
		timer.removeCallbacks(expireRetries);
		retries.reset();
	}

	@Override public void networkLost() {
		synchronized (mMainloopLock) {
			if ("gp".equals(getStringPref("vpn_protocol")) && !mRequestDisconnect) {
				if (!startRetryTimer()) stopVPN();
				else markRecovering();
			}
		}
	}

	@Override
	public void pause () {
		log("PAUSE");
		synchronized (mMainloopLock) {
			if (!mRequestPause && !mRequestDisconnect && mOC != null) {
				mRequestPause = true;
				if (!betweenLoops) mOC.pause();
			}
		}
	}

	@Override
	public void resume() {
		log("RESUME");
		synchronized (mMainloopLock) {
			if (retryExpired()) {
				stopVPN();
				return;
			}
			if (mRequestPause) {
				mRequestPause = false;
				mMainloopLock.notify();
			}
		}
	}

	@Override
	public boolean stopVPN() {
		log("STOP");
		synchronized (mMainloopLock) {
			if (mRequestDisconnect || mOC == null) {
				return true;
			}
			mRequestDisconnect = true;
			mRequestPause = false;
			SamlDialog login = saml;
			if (login != null) login.complete(null);
			mOC.cancel();
			mMainloopLock.notify();
		}
		return true;
	}

	public void requestStats() {
		boolean noStats = false;
		synchronized (mMainloopLock) {
			if (mRequestPause || mRequestDisconnect || mOC == null) {
				noStats = true;
			} else {
				mOC.requestStats();
			}
		}
		if (noStats) {
			// Generate fake callback to the activity that requested stats, so it
			// isn't waiting forever for a nonexistent event
			mOpenVPNService.setStats(null);
		}
	}

	public void prefChanged() {
		updateLogLevel();
	}

}

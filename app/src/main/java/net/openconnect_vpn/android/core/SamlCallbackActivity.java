package net.openconnect_vpn.android.core;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Toast;

/** A custom scheme is untrusted. Require an active request and explicit account confirmation. */
public final class SamlCallbackActivity extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        SamlDialog session = SamlDialog.pending.get();
        Intent intent = getIntent();
        setIntent(new Intent());
        if (session == null || !Intent.ACTION_VIEW.equals(intent.getAction())) {
            finish();
            return;
        }
        try {
            SamlResult result = SamlResult.parse(intent.getData());
            new AlertDialog.Builder(this)
                    .setTitle("Confirm VPN sign-in")
                    .setMessage("Connect to " + session.server + " as " + result.user
                            + "? Continue only if you just signed in with this account.")
                    .setPositiveButton("Connect", (d, w) -> finishLogin(session, result))
                    .setNegativeButton(android.R.string.cancel, (d, w) -> finishLogin(session, null))
                    .setOnCancelListener(d -> finishLogin(session, null)).show();
        } catch (IllegalArgumentException e) {
            Toast.makeText(this, "Invalid SAML result. Return to OpenConnect to retry.",
                    Toast.LENGTH_LONG).show();
            finish();
        }
    }

    private void finishLogin(SamlDialog session, SamlResult result) {
        if (SamlDialog.pending.compareAndSet(session, null)) {
            session.complete(result);
            startActivity(new Intent(this, net.openconnect_vpn.android.MainActivity.class)
                    .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
        }
        finish();
    }
}

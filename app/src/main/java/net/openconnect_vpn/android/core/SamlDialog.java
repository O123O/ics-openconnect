package net.openconnect_vpn.android.core;

import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.util.Base64;
import android.view.WindowManager;
import android.widget.ArrayAdapter;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Spinner;
import android.widget.Toast;

import java.io.IOException;
import java.net.URI;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

final class SamlDialog extends UserDialog {
    static final AtomicReference<SamlDialog> pending = new AtomicReference<>();
    private static final String POST = "data:text/html;base64,";
    private final CountDownLatch done = new CountDownLatch(1);
    private final Handler main = new Handler(Looper.getMainLooper());
    final String server;
    private final String request;
    private volatile SamlResult result;
    private AlertDialog dialog;
    private SamlPost post;
    private boolean launched;
    private String failure;

    SamlDialog(SharedPreferences prefs, String request, String server) {
        super(prefs);
        this.server = server;
        this.request = request;
    }

    // Called from the VPN thread. The browser can stop and recreate the main activity.
    @Override public Object waitForResponse() {
        try {
            if (!done.await(10, TimeUnit.MINUTES)) complete(null);
        } catch (InterruptedException e) {
            complete(null);
            Thread.currentThread().interrupt();
        } finally {
            pending.compareAndSet(this, null);
            main.post(() -> {
                if (post != null) post.close();
                if (dialog != null) dialog.dismiss();
            });
        }
        return result == null ? null : new String[]{result.user, result.field, result.secret};
    }

    synchronized void complete(SamlResult value) {
        if (done.getCount() == 0) return;
        result = value;
        done.countDown();
    }

    private void open(Context context) {
        try {
            String url = request;
            if (request.startsWith(POST)) {
                if (post != null) post.close();
                post = new SamlPost(Base64.decode(request.substring(POST.length()), Base64.DEFAULT));
                url = post.url();
            } else {
                URI uri = URI.create(url);
                if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                        || uri.getUserInfo() != null) throw new IllegalArgumentException();
            }
            if (!pending.compareAndSet(null, this) && pending.get() != this)
                throw new IllegalArgumentException();
            context.startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url))
                    .addCategory(Intent.CATEGORY_BROWSABLE));
            launched = true;
        } catch (IllegalArgumentException | IOException | ActivityNotFoundException | SecurityException e) {
            pending.compareAndSet(this, null);
            failure = "Could not open sign-in. Check that an HTTPS browser is installed.";
            Toast.makeText(context, failure, Toast.LENGTH_LONG).show();
        }
    }

    @Override public void onStart(Context context) {
        super.onStart(context);
        if (done.getCount() == 0) return;
        LinearLayout fields = new LinearLayout(context);
        fields.setOrientation(LinearLayout.VERTICAL);
        int inset = (int)(24 * context.getResources().getDisplayMetrics().density);
        fields.setPadding(inset, 0, inset, 0);
        EditText user = new EditText(context);
        user.setHint("SAML username");
        user.setSingleLine();
        Spinner type = new Spinner(context);
        type.setAdapter(new ArrayAdapter<>(context, android.R.layout.simple_spinner_dropdown_item,
                new String[]{"prelogin-cookie", "portal-userauthcookie", "token"}));
        EditText cookie = new EditText(context);
        cookie.setHint("One-time sign-in value");
        cookie.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        cookie.setSaveEnabled(false);
        if (android.os.Build.VERSION.SDK_INT >= 26)
            cookie.setImportantForAutofill(android.view.View.IMPORTANT_FOR_AUTOFILL_NO);
        fields.addView(user);
        fields.addView(type);
        fields.addView(cookie);
        String message = "Sign in to " + server + " in your browser. Return through the OpenConnect link, "
                + "or enter the sign-in result manually below. Never enter your account password here.";
        dialog = new AlertDialog.Builder(context).setTitle("GlobalProtect SAML")
                .setMessage(failure == null ? message : failure + "\n" + message).setView(fields)
                .setNeutralButton("Browser", null).setPositiveButton("Submit", null)
                .setNegativeButton(android.R.string.cancel, (d, w) -> complete(null))
                .setOnCancelListener(d -> complete(null)).create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setOnClickListener(v -> open(context));
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(v -> {
            try {
                complete(new SamlResult(user.getText().toString().trim(),
                        type.getSelectedItem().toString(), cookie.getText().toString().trim()));
            } catch (IllegalArgumentException e) {
                cookie.setError("Check the username and sign-in value");
            }
        });
        if (!launched && failure == null) open(context);
    }

    @Override public void onStop(Context context) {
        super.onStop(context);
        if (dialog != null) dialog.dismiss();
        dialog = null;
    }
}

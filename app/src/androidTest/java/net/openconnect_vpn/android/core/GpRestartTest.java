package net.openconnect_vpn.android.core;

import android.content.Context;
import android.content.SharedPreferences;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.Test;
import java.util.UUID;
import static org.junit.Assert.*;

public class GpRestartTest {
    @Test public void restart() {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        SharedPreferences prefs = context.getSharedPreferences("gp-restart-test", Context.MODE_PRIVATE);
        String[] fields = {"test-user", "synthetic-ticket", null};
        if ("read".equals(InstrumentationRegistry.getArguments().getString("phase"))) {
            assertNotEquals(prefs.getInt("pid", -1), android.os.Process.myPid());
            GpSession session = new GpSession(context, prefs);
            try {
                assertArrayEquals(fields, session.read(System.currentTimeMillis()).fields);
            } finally {
                session.clear();
                prefs.edit().clear().commit();
            }
        } else {
            prefs.edit().clear().putString("profile_uuid", UUID.randomUUID().toString())
                    .putInt("pid", android.os.Process.myPid())
                    .putString("server_address", "example.invalid").commit();
            GpSession session = new GpSession(context, prefs);
            assertTrue(session.save("https://gateway.example.invalid:443", fields, System.currentTimeMillis(), null));
        }
    }
}

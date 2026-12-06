package org.gnunet.consumer;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Build;
import android.os.Process;
import androidx.test.core.app.ApplicationProvider;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.test.platform.io.PlatformTestStorageRegistry;
import java.io.FileInputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;
import org.json.JSONObject;
import org.junit.Test;

public final class NodeLifecycleTest {
    @Test(timeout = 120_000)
    public void restartKeepsTheOriginalPeer() throws Exception {
        Context context = ApplicationProvider.getApplicationContext();
        byte[] original = NodeLifecycle.startAndStop(context);
        assertEquals("GNUnet peer identity width", 32, original.length);
        assertFalse("GNUnet returned an empty peer identity", Arrays.equals(original, new byte[32]));
        assertArrayEquals("Outbound restart changed the peer identity", original,
                NodeLifecycle.startOutboundAndStop(context));

        var instrumenter = InstrumentationRegistry.getInstrumentation().getContext();
        var installed = new JSONObject()
                .put("app_sha256", installedApk(context.getApplicationInfo()))
                .put("test_sha256", installedApk(instrumenter.getApplicationInfo()))
                .put("api", Build.VERSION.SDK_INT)
                .put("abi", Build.SUPPORTED_ABIS[0])
                .put("process_64_bit", Process.is64Bit())
                .put("fingerprint", Build.FINGERPRINT);
        try (OutputStream output = PlatformTestStorageRegistry.getInstance()
                .openOutputFile("gnunet-installed-apks.json")) {
            output.write(installed.toString().getBytes(StandardCharsets.UTF_8));
        }
    }

    private static String installedApk(ApplicationInfo app) throws Exception {
        if (app.splitSourceDirs != null && app.splitSourceDirs.length != 0) {
            throw new IllegalStateException("Expected a single installed APK for " + app.packageName);
        }
        var digest = MessageDigest.getInstance("SHA-256");
        try (var stream = new FileInputStream(app.sourceDir)) {
            byte[] bytes = new byte[64 * 1024];
            for (int count; (count = stream.read(bytes)) != -1; ) {
                digest.update(bytes, 0, count);
            }
        }
        return String.format(Locale.ROOT, "%064x", new BigInteger(1, digest.digest()));
    }
}

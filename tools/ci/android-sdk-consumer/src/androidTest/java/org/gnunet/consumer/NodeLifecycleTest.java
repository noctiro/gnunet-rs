package org.gnunet.consumer;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

import android.content.Context;
import androidx.test.core.app.ApplicationProvider;
import java.util.Arrays;
import org.junit.Test;

public final class NodeLifecycleTest {
    @Test(timeout = 120_000)
    public void restartKeepsTheOriginalPeer() throws InterruptedException {
        Context context = ApplicationProvider.getApplicationContext();
        byte[] original = NodeLifecycle.startAndStop(context);
        assertEquals("GNUnet peer identity width", 32, original.length);
        assertFalse("GNUnet returned an empty peer identity", Arrays.equals(original, new byte[32]));
        assertArrayEquals("Restart changed the peer identity", original, NodeLifecycle.startAndStop(context));
    }
}

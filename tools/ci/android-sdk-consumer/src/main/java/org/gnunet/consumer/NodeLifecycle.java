package org.gnunet.consumer;

import android.content.Context;
import android.os.SystemClock;
import org.gnunet.sdk.GnunetNode;

public final class NodeLifecycle {
    private NodeLifecycle() {}

    public static byte[] startAndStop(Context context) throws InterruptedException {
        try (GnunetNode node = GnunetNode.Companion.start(context, null)) {
            GnunetNode.Ready ready = awaitPhase(node, GnunetNode.Phase.READY, 40_000).getReady();
            if (ready == null || ready.getTcpPort() == 0 || ready.getUdp4Port() == 0) {
                throw new IllegalStateException("GNUnet did not expose its bound TCP and UDP ports");
            }
            node.notifyNetworkChange();
            node.requestStop();
            awaitPhase(node, GnunetNode.Phase.STOPPED, 10_000);
            return ready.getPeer();
        }
    }

    private static GnunetNode.Snapshot awaitPhase(
            GnunetNode node, GnunetNode.Phase phase, long timeoutMs) throws InterruptedException {
        long deadline = SystemClock.elapsedRealtime() + timeoutMs;
        while (true) {
            GnunetNode.Snapshot snapshot = node.snapshot();
            if (snapshot.getNetworkError() == null && snapshot.getPhase() == phase) {
                return snapshot;
            }
            if (snapshot.getNetworkError() != null || snapshot.getPhase() == GnunetNode.Phase.FAILED
                    || snapshot.getPhase() == GnunetNode.Phase.STOPPED
                    || SystemClock.elapsedRealtime() >= deadline) {
                throw new IllegalStateException("Expected GNUnet phase " + phase + ": " + snapshot);
            }
            Thread.sleep(25);
        }
    }
}

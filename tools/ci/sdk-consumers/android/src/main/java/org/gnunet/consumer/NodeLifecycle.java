package org.gnunet.consumer;

import android.content.Context;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import java.io.FileDescriptor;
import java.io.IOException;
import java.net.InetAddress;
import java.net.SocketException;
import java.util.HashSet;
import java.util.Set;
import org.gnunet.sdk.GnunetNode;

public final class NodeLifecycle {
    private NodeLifecycle() {}

    public static byte[] startAndStop(Context context) throws InterruptedException, ErrnoException, IOException {
        InetAddress loopback4 = InetAddress.getByName("127.0.0.1");
        InetAddress loopback6 = InetAddress.getByName("::1");
        GnunetNode.Ready ready;
        var listening = new GnunetNode.PeerTransport.Listening("127.0.0.1:0", "127.0.0.1:0", "[::1]:0");
        try (GnunetNode node = GnunetNode.Companion.start(context, null, null, listening)) {
            ready = awaitPhase(node, GnunetNode.Phase.READY, 40_000).getReady();
            checkListeners(ready, loopback4, loopback6);
            checkPortOwnership(ready, true);
            node.notifyNetworkChange();
            stop(node);
        }
        checkPortOwnership(ready, false);
        return ready.getPeer();
    }

    public static byte[] startOutboundAndStop(Context context) throws InterruptedException {
        try (GnunetNode node = GnunetNode.Companion.start(
                context, null, null, GnunetNode.PeerTransport.OutboundTcp.INSTANCE)) {
            GnunetNode.Ready ready = awaitPhase(node, GnunetNode.Phase.READY, 40_000).getReady();
            if (ready == null || !ready.getListeners().isEmpty() || ready.getUnixMtu() != null) {
                throw new IllegalStateException("Outbound TCP opened peer listeners");
            }
            stop(node);
            return ready.getPeer();
        }
    }

    private static void stop(GnunetNode node) throws InterruptedException {
        node.requestStop();
        awaitPhase(node, GnunetNode.Phase.STOPPED, 10_000);
    }

    private static void checkListeners(GnunetNode.Ready ready, InetAddress loopback4, InetAddress loopback6) {
        if (ready == null || ready.getListeners().size() != 3) {
            throw new IllegalStateException("Expected one TCP and two UDP listeners");
        }
        Set<InetAddress> udp = new HashSet<>();
        udp.add(loopback4);
        udp.add(loopback6);
        for (var listener : ready.getListeners()) {
            var endpoint = listener.getAddress();
            InetAddress address = endpoint.getInetAddress();
            boolean expected = switch (listener.getTransport()) {
                case TCP -> loopback4.equals(address);
                case UDP -> udp.remove(address);
                default -> false;
            };
            if (!expected || listener.getPort() == 0
                    || (endpoint instanceof GnunetNode.ListenerAddress.Ipv6 ipv6
                        && (ipv6.getScopeId() != 0 || ipv6.getFlowInfo() != 0))) {
                throw new IllegalStateException("Unexpected GNUnet listener: " + listener.getTransport() + " " + address);
            }
        }
        if (!udp.isEmpty()) {
            throw new IllegalStateException("Missing GNUnet UDP listeners: " + udp);
        }
    }

    private static void checkPortOwnership(GnunetNode.Ready ready, boolean occupied)
            throws ErrnoException, SocketException {
        for (var listener : ready.getListeners()) {
            var endpoint = listener.getAddress();
            int family = endpoint instanceof GnunetNode.ListenerAddress.Ipv4 ? OsConstants.AF_INET : OsConstants.AF_INET6;
            int type = listener.getTransport() == GnunetNode.Transport.TCP ? OsConstants.SOCK_STREAM : OsConstants.SOCK_DGRAM;
            checkBind(endpoint.getInetAddress(), listener.getPort(), family, type, occupied);
        }
    }

    private static void checkBind(InetAddress host, int port, int family, int type, boolean occupied)
            throws ErrnoException, SocketException {
        // An exclusive bind observes release of this exact port without a TCP
        // connection leaving TIME_WAIT state that could outlive the node.
        FileDescriptor socket = Os.socket(family, type, 0);
        try {
            try {
                Os.bind(socket, host, port);
            } catch (ErrnoException e) {
                if (occupied && e.errno == OsConstants.EADDRINUSE) return;
                throw e;
            }
            if (occupied) {
                throw new IllegalStateException("GNUnet reported an unbound port: " + port + " (socket type " + type + ")");
            }
        } finally {
            Os.close(socket);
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

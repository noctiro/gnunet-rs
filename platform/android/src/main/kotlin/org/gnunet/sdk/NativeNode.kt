package org.gnunet.sdk

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

internal fun interface NativeSocketProtection {
    fun protect(socketFd: Int): Boolean
}

/** One listener copied from the C SDK. Constructed by node_jni.c. */
internal class NativeListener(
    private val transport: Int,
    private val family: Int,
    private val port: Int,
    private val scopeId: Long,
    private val flowInfo: Long,
    private val octets: ByteArray,
) {
    fun toListener(): GnunetNode.Listener {
        val kind = when (transport) {
            1 -> GnunetNode.Transport.TCP
            2 -> GnunetNode.Transport.UDP
            3 -> GnunetNode.Transport.QUIC
            4 -> GnunetNode.Transport.HTTP3
            else -> error("Unknown GNUnet listener transport $transport")
        }
        val address = when (family) {
            4 -> GnunetNode.ListenerAddress.Ipv4(InetAddress.getByAddress(octets) as Inet4Address)
            // The family-specific constructor also preserves IPv4-mapped IPv6 addresses.
            6 -> GnunetNode.ListenerAddress.Ipv6(Inet6Address.getByAddress(null, octets, -1), scopeId, flowInfo)
            else -> error("Unknown GNUnet listener address family $family")
        }
        return GnunetNode.Listener(kind, address, port)
    }
}

internal object NativeNode {
    init {
        System.loadLibrary("gnunet_node_android")
    }

    external fun start(
        stateDir: ByteArray,
        ipcDir: ByteArray,
        configFile: ByteArray,
        bootstrapDataDirectory: ByteArray,
        tcpBind: ByteArray,
        udp4Bind: ByteArray,
        udp6Bind: ByteArray,
        dnsServers: ByteArray,
        listenForPeers: Boolean,
        startupTimeoutMs: Int,
        drainTimeoutMs: Int,
        protector: NativeSocketProtection?,
        maximumPacket: Int,
        handleOut: LongArray,
    ): Int

    external fun stop(handle: Long): Int
    external fun notifyNetworkChange(handle: Long): Int
    external fun setDnsServers(handle: Long, servers: ByteArray): Int
    external fun snapshot(handle: Long, values: IntArray, peer: ByteArray): Int
    external fun listeners(handle: Long, count: Int): Array<NativeListener>
    external fun error(handle: Long): ByteArray
    external fun destroy(handle: Long)
    external fun vpnNext(handle: Long, token: LongArray, fields: IntArray, addresses: ByteArray): Int
    external fun vpnCheckSubmission(handle: Long, epoch: Long, revision: Long): Int
    external fun vpnInstalled(handle: Long, epoch: Long, revision: Long, fd: Int): Int
    external fun vpnComplete(handle: Long, epoch: Long, revision: Long, outcome: Int, diagnostic: ByteArray?): Int
    external fun vpnFence(handle: Long): Int
    external fun vpnRevoke(handle: Long, routesAbsent: Boolean): Int
    external fun vpnDestroy(handle: Long)
}

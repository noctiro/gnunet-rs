# Android node SDK

`org.gnunet.sdk.GnunetNode` embeds the [node SDK](../sdk/README.md) on Android
API 24 and later.
For an init-managed native node in a vendor image, see the
[Android system integration](system/README.md).

## Android library build

Follow the [AAR build guide](tools/README.md#requirements-and-invocation) for
the current [ABI profile](sdk-profile.properties).

## Add the SDK to an app

Extract `target/android-sdk/gnunet-node-android-maven.zip`. Add the extracted
`maven` directory to the app's dependency repositories in
`settings.gradle.kts`, alongside its existing repositories.

```kotlin
maven {
    url = uri("third-party/gnunet/maven")
    content { includeModule("io.github.noctiro", "gnunet-node-android") }
}
```

In the app module, use the Maven coordinate in the generated `artifact.json`.

```kotlin
dependencies {
    implementation("io.github.noctiro:gnunet-node-android:0.1.0")
}
```

Gradle resolves the SDK's Kotlin runtime dependency through the Maven
metadata. Apps importing the flat `gnunet-node-android.aar` manage that
dependency themselves.
[Android library dependencies](https://developer.android.com/studio/projects/android-library#UseLibraryInOtherProjects)

## Application ownership

Start and close the node on a background thread. An app using Kotlin coroutines
can use `Dispatchers.IO` for both calls.

```kotlin
val node = withContext(Dispatchers.IO) {
    GnunetNode.start(applicationContext)
}

// Retain node in the application owner and inspect node.snapshot() as needed.
node.requestStop()
withContext(Dispatchers.IO) { node.close() }
```

`start(Context, ...)` accepts an optional GNUnet configuration file and
creates private state and IPC directories under `noBackupFilesDir`, so Android
backups omit the peer key. It observes the default network until the node stops.

The default `PeerTransport.Listening()` binds peer listeners to loopback. Use
`PeerTransport.Listening(tcpBind = ..., udp4Bind = ..., udp6Bind = ...)` to select
numeric addresses for TCP, IPv4 UDP and IPv6 UDP independently. Set `tcpBind`
to `null` for UDP-only or [configuration-only](../sdk/README.md#inputs-and-capabilities)
listeners. Pass `peerTransport = GnunetNode.PeerTransport.OutboundTcp`
to `GnunetNode.start` for [outbound TCP](../sdk/README.md#inputs-and-capabilities).

## Bootstrap HELLOs

For [packaged HELLOs](../sdk/README.md#bootstrap-hellos), call
`AndroidNodeOptions.installIncludedHellos(context)` on a background thread and
pass its directory as `bootstrapDataDirectory`. Android reuses identical
generations under `noBackupFilesDir`. Apps can stage the same `gnunet/` layout
in their own assets or supply an existing filesystem data directory.

## Node status and DNS policy

`snapshot()` exposes the [common readiness and failure state](../sdk/README.md#inputs-and-capabilities).
Read the unsigned IPv6 scope and flow values from `ListenerAddress.Ipv6`
separately from its `Inet6Address`. Network observer failures appear in
`Snapshot.networkError` and request stop.

The default observer clears old upstreams on handoff and suppresses native DNS
when Android Private DNS is active or strict. Link-local IPv6 DNS requires a
known interface scope. For app-owned DNS policy, use `start(Options)` and
`node.setDnsServers(listOf("192.0.2.53:53", "[fe80::53%4]:53"))`;
an empty list clears upstreams. When the default observer is active, its next
link update replaces the manual list.

## Android VPN

Subclass `GnunetVpnService` and declare it with Android's
`BIND_VPN_SERVICE` permission and VPN service action. The app owns the
permission UI and foreground notification. Launch the intent from
`GnunetVpnService.prepareConsent(context)` when Android requires consent.
Declare a single GNUnet VPN service for the application. The process keeps one
VPN grant until its original node and tunnel retire, including across
service recreation.
[Android VPN lifecycle](https://developer.android.com/develop/connectivity/vpn)

Call `startNode(options, maximumPacket = 1500)` from the service on a
background thread after consent. The SDK applies the configured GNUnet
VPN prefixes and MTU with Android's `VpnService.Builder`. Rust duplicates
the original nonblocking tunnel descriptor and handles IP packets. The
service protects each original upstream socket before native use and
rejects sockets that Android does not protect.
[Android descriptor and socket protection](https://developer.android.com/reference/android/net/VpnService)

Use `AndroidNodeOptions.forVpn(context)` for private storage and an empty DNS
configuration. Set `Options.peerTransport` to select the same transport modes
as an ordinary node. The default `Upstream.SystemDefault` uses Android's protected
socket routing. Physical-network callbacks request address rescans. Native
DNS remains disabled because these callbacks cannot qualify the system
network used for a particular protected socket.

Pass `upstream = Upstream.Pinned(network)` to select an accessible physical
Internet network explicitly. The service binds each original socket to that
network before applying VPN protection and reports it as the VPN's underlying
network. DNS comes from that network's current link properties. Active or
strict Private DNS clears the native DNS upstreams. Both VPN policies reject
manual DNS inputs. Loss of the selected network clears its DNS, requests an
address rescan and prevents new socket binding.
Choose a new network for a new VPN node when the app's policy changes.
[Android network-specific socket binding](https://developer.android.com/reference/android/net/Network#bindSocket(java.io.FileDescriptor)) ·
[Android connectivity callbacks](https://developer.android.com/reference/android/net/ConnectivityManager#registerNetworkCallback(android.net.NetworkRequest,%20android.net.ConnectivityManager.NetworkCallback))

For app-initiated shutdown, call `close()` on a background thread. Revocation
or destruction fences new packets and socket protection while the worker
retires. An uncertain descriptor close keeps the process reservation. Use
`onVpnRetiring` to retire additional app-owned resources.

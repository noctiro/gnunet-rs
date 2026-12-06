# watchOS GNS consumer

This standalone Apple Watch app links the SDK's `GNUnetGNSClient` product.
It sends an HTTPS request to a GNUnet deployment's GNS REST endpoint and
displays the returned A records or the lookup error.

## Build

Extract `GNUnetGNSClient.zip` so its `GNUnetGNSClient/` package sits
beside a copy of `WatchConsumer/`. From that parent directory:

```sh
for arch in arm64 arm64_32; do
    minimum=9.0
    [ "$arch" != arm64 ] || minimum=26.0
    xcodebuild -project WatchConsumer/WatchConsumer.xcodeproj -scheme WatchConsumer \
        -sdk watchos -destination 'generic/platform=watchOS' \
        -derivedDataPath "build-watch-$arch" -jobs 1 \
        ARCHS="$arch" WATCHOS_DEPLOYMENT_TARGET="$minimum" CODE_SIGNING_ALLOWED=NO build
done
xcodebuild -project WatchConsumer/WatchConsumer.xcodeproj -scheme WatchConsumer \
    -sdk watchsimulator -destination 'generic/platform=watchOS Simulator' \
    -derivedDataPath build-watch-simulator -jobs 1 \
    ARCHS="$(uname -m)" CODE_SIGNING_ALLOWED=NO build
```

The fixture targets watchOS 9 or later on arm64_32 and on the simulator.
The arm64 device slice targets watchOS 26 or later. Neither Watch
architecture requires a Rust slice.

## Try a signed lookup

Open `WatchConsumer.xcodeproj` in Xcode. Choose your development team and a
bundle identifier available to that team, then run on your Apple Watch.
Enter the HTTPS origin of a deployment exposing the official `/gns` endpoint
and a name for which it resolves an A record. Tap **Look up A** and compare
the displayed IPv4 addresses with the deployment's expected records. Try an
unknown name to check that lookup failures are displayed.
With a deliberately delayed lookup, tap **Cancel** while it is in flight and
verify that its late answer cannot replace the cancellation or a later query.

The HTTPS hostname and certificate must be trusted by the watch. The app
uses the deployment's GNS resolver and does not perform local GNS validation.

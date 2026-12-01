#!/bin/bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 || ( $# -eq 2 && $2 != --intel-simulator ) ]]; then
    printf 'Usage: %s ARCHIVE [--intel-simulator]\n' "$0" >&2
    exit 2
fi

archive=$1
shift
fixture=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$fixture/../../.." && pwd)
configurations=$(sh "$repo/platform/ios/build-sdk.sh" "$@" --link-profiles)
output="$repo/target/ios"
mkdir -p "$output"
consumer=$(mktemp -d "$output/consumer.XXXXXXXX")
printf 'iOS consumer build: %s\n' "$consumer"
cp -R "$fixture/." "$consumer/"
ditto -x -k --norsrc "$archive" "$consumer"

package="$consumer/GNUnetNode"
for file in Package.swift GNUnetNodeNative.xcframework/Info.plist LICENSE NOTICE.md THIRD_PARTY_LICENSES.txt; do
    if [[ ! -s "$package/$file" ]]; then
        printf 'Missing or empty iOS SDK file: %s\n' "$file" >&2
        exit 1
    fi
done

verify_executable() {
    local binary=$1 arch=$2 actual
    if [[ ! -x "$binary" ]]; then
        printf 'Missing iOS consumer executable: %s\n' "$binary" >&2
        return 1
    fi
    actual=$(xcrun lipo -archs "$binary")
    if [[ "$actual" != "$arch" ]]; then
        printf 'Expected %s in %s, found %s\n' "$arch" "$binary" "$actual" >&2
        return 1
    fi
}

verify_extension() {
    local app=$1 target=$2 point=$3 principal=$4 arch=$5 bundle
    bundle="$app/PlugIns/$target.appex"
    verify_executable "$bundle/$target" "$arch"
    [[ $(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionPointIdentifier' \
        "$bundle/Info.plist") == "com.apple.networkextension.$point" ]]
    [[ $(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionPrincipalClass' \
        "$bundle/Info.plist") == "$target.$principal" ]]
}

while read -r sdk arch; do
    case "$sdk" in
        iphonesimulator) destination='generic/platform=iOS Simulator' ;;
        iphoneos) destination='generic/platform=iOS' ;;
        *) exit 2 ;;
    esac
    derived="$consumer/build-$sdk-$arch"
    xcodebuild -project "$consumer/Consumer.xcodeproj" -scheme Consumer -configuration Debug \
        -destination "$destination" -derivedDataPath "$derived" -jobs "${GNUNET_IOS_BUILD_JOBS:-1}" \
        ARCHS="$arch" CODE_SIGNING_ALLOWED=NO build </dev/null 2>&1 | tee "$consumer/link-$sdk-$arch.log"
    app="$derived/Build/Products/Debug-$sdk/Consumer.app"
    verify_executable "$app/Consumer" "$arch"
    verify_extension "$app" TunnelProvider packet-tunnel PacketTunnelProvider "$arch"
    verify_extension "$app" DnsProxyProvider dns-proxy DnsProxyProvider "$arch"
done <<< "$configurations"

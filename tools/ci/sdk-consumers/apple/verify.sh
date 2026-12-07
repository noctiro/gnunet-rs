#!/bin/bash
set -euo pipefail

usage() {
    printf 'Usage: %s ARCHIVE [--ci-profile PROFILE | PROFILE_OPTIONS] [--output DIRECTORY] [--retain-replay]\n' "$0" >&2
    printf '%s\n' 'Profile options: [--family ios|visionos|tvos|watchos|mac | --all-platforms | [--intel-simulator] [--visionos] [--tvos] [--mac-catalyst] [--macos]] [[--run-simulator [--install-missing-simulator-runtimes]] [--run-native] | --native-only]' >&2
    exit 2
}

[[ $# -gt 0 ]] || usage
archive=$1
shift
profile_options=(--link-profiles)
family=
run_simulator=false
install_runtimes=false
run_native=false
native_only=false
output=
ci_profile=
retain_replay=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --all-platforms|--intel-simulator|--visionos|--tvos|--mac-catalyst|--macos) profile_options+=("$1") ;;
        --family)
            [[ -z $family && $# -ge 2 ]] || usage
            case "$2" in ios|visionos|tvos|watchos|mac) family=$2 ;; *) usage ;; esac
            shift ;;
        --run-simulator) [[ $run_simulator == false ]] || usage; run_simulator=true ;;
        --install-missing-simulator-runtimes) [[ $install_runtimes == false ]] || usage; install_runtimes=true ;;
        --run-native) [[ $run_native == false ]] || usage; run_native=true ;;
        --native-only) [[ $native_only == false ]] || usage; native_only=true ;;
        --ci-profile) [[ -z $ci_profile && $# -ge 2 && -n $2 ]] || usage; ci_profile=$2; shift ;;
        --retain-replay) [[ $retain_replay == false ]] || usage; retain_replay=true ;;
        --output) [[ -z $output && $# -ge 2 && -n $2 ]] || usage; output=$2; shift ;;
        *) usage ;;
    esac
    shift
done
fixture=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo=$(CDPATH='' cd -- "$fixture/../../../.." && pwd)
expected_arch=
if [[ -n $ci_profile ]]; then
    [[ -z $family && ${#profile_options[@]} == 1 && $run_simulator == false && $install_runtimes == false \
        && $run_native == false && $native_only == false ]] || usage
    selection=$(python3 -B "$fixture/ci_profiles.py" "$ci_profile")
    read -r family expected_arch <<< "$selection"
    if [[ $expected_arch == - ]]; then
        run_simulator=true
        install_runtimes=true
    else
        native_only=true
    fi
fi
if "$install_runtimes" && ! "$run_simulator"; then usage; fi
if [[ -n $family ]]; then
    [[ ${#profile_options[@]} == 1 ]] || usage
    if [[ $family == mac ]]; then
        [[ $run_simulator == false ]] || usage
    else
        [[ $native_only == false && $run_native == false ]] || usage
    fi
    profile_options+=(--all-platforms)
fi
if "$native_only"; then
    [[ $run_native == false && $run_simulator == false ]] || usage
    run_native=true
fi
if "$run_native"; then
    native_arch=$(uname -m)
    if [[ -n $expected_arch && $native_arch != "$expected_arch" ]]; then
        printf 'Apple SDK CI profile %s requires %s; runner is %s\n' "$ci_profile" "$expected_arch" "$native_arch" >&2
        exit 1
    fi
fi
configurations=$(sh "$repo/platform/apple/build-sdk.sh" "${profile_options[@]}")
simulator_profiles=
if "$run_simulator"; then
    simulator_profiles=$(python3 -B "$fixture/run_simulator.py" profiles)
fi
if [[ -n $family ]]; then
    configurations=$(awk -v family="$family" '$5 == family' <<< "$configurations")
    if [[ $family != watchos && -z $configurations ]]; then
        printf 'No Apple SDK profiles for %s\n' "$family" >&2
        exit 1
    fi
fi
if "$run_native"; then
    native_configurations=$(awk -v arch="$native_arch" \
        '($1 == "macosx" || $1 == "maccatalyst") && $2 == arch' <<< "$configurations")
    if [[ -z $native_configurations ]]; then
        printf 'No macOS or Mac Catalyst slice for %s. Select --macos, --mac-catalyst or --all-platforms.\n' \
            "$native_arch" >&2
        exit 2
    fi
    if "$native_only"; then
        configurations=$native_configurations
    fi
fi
watch_profiles=
if ! "$native_only" && [[ -z $family || $family == watchos ]]; then
    watch_profiles=$(cat "$fixture/watch-profiles.tsv")
fi

expected_links=()
while read -r profile arch _; do
    [[ -n $profile ]] || continue
    expected_links+=(--expect-link "$profile/$arch")
    if [[ $profile == macosx ]]; then
        expected_links+=(--expect-link "macos-system-extension/$arch")
    fi
done <<< "$configurations"
while IFS=$'\t' read -r sdk arch _; do
    [[ -n $sdk ]] || continue
    expected_links+=(--expect-link "$sdk/$arch")
done <<< "$watch_profiles"
if [[ -n $output ]]; then
    mkdir -p -- "$(dirname -- "$output")"
    mkdir -- "$output"
    consumer=$(CDPATH='' cd -- "$output" && pwd)
else
    output="$repo/target/apple"
    mkdir -p "$output"
    consumer=$(mktemp -d "$output/consumer.XXXXXXXX")
fi
printf 'Apple SDK consumer: %s\n' "$consumer"
cp -R "$fixture/." "$consumer/"
if "$retain_replay"; then
    archive_digest=$(shasum -a 256 < "$archive")
fi
mkdir "$consumer/sdk-extract"
ditto -x -k --norsrc "$archive" "$consumer/sdk-extract"

require_files() {
    local package=$1 file
    shift
    for file; do
        if [[ -s "$package/$file" ]]; then continue; fi
        printf 'Missing or empty Apple SDK file: %s\n' "$package/$file" >&2
        exit 1
    done
}

if [[ $family == watchos ]]; then
    package="$consumer/GNUnetGNSClient"
    mv "$consumer/sdk-extract/GNUnetGNSClient" "$package"
    require_files "$package" Package.swift LICENSE
else
    package="$consumer/GNUnetNode"
    mv "$consumer/sdk-extract/GNUnetNode" "$package"
    require_files "$package" Package.swift GNUnetNodeNative.xcframework/Info.plist LICENSE NOTICE.md THIRD_PARTY_LICENSES.txt
    if [[ -n $watch_profiles ]]; then
        ln -s GNUnetNode/gns-client "$consumer/GNUnetGNSClient"
    fi
fi
rmdir "$consumer/sdk-extract"

verify_executable() {
    local binary=$1 arch=$2 platform=$3 minimum=$4 actual build
    if [[ ! -x "$binary" ]]; then
        printf 'Missing Apple SDK consumer executable: %s\n' "$binary" >&2
        return 1
    fi
    actual=$(xcrun lipo -archs "$binary")
    if [[ "$actual" != "$arch" ]]; then
        printf 'Expected %s in %s, found %s\n' "$arch" "$binary" "$actual" >&2
        return 1
    fi
    build=$(xcrun vtool -show-build "$binary")
    actual=$(awk '$1 == "platform" { print $2 }' <<< "$build")
    if [[ $actual != "$platform" ]]; then
        printf 'Expected Mach-O platform %s in %s, found %s\n' "$platform" "$binary" "$actual" >&2
        return 1
    fi
    actual=$(awk '$1 == "minos" { print $2 }' <<< "$build")
    if [[ $actual != "$minimum" ]]; then
        printf 'Expected Mach-O minimum OS %s in %s, found %s\n' "$minimum" "$binary" "$actual" >&2
        return 1
    fi
}

verify_device_family() {
    local plist=$1 expected=$2 actual
    if [[ ! -f $plist ]]; then
        printf 'Missing Apple SDK bundle plist: %s\n' "$plist" >&2
        return 1
    fi
    if [[ -z $expected ]]; then
        if /usr/libexec/PlistBuddy -c 'Print :UIDeviceFamily' "$plist" >/dev/null 2>&1; then
            printf 'Unexpected device family in %s\n' "$plist" >&2
            return 1
        fi
        return 0
    fi
    actual=$(/usr/libexec/PlistBuddy -c 'Print :UIDeviceFamily' "$plist" \
        | awk '$1 ~ /^[0-9]+$/ { print $1 }' | LC_ALL=C sort | paste -sd' ' -)
    if [[ "$actual" != "$expected" ]]; then
        printf 'Expected device families [%s] in %s, found [%s]\n' "$expected" "$plist" "$actual" >&2
        return 1
    fi
}

verify_extension() {
    local bundle=$1 target=$2 point=$3 principal=$4 minimum=$5 plist
    plist="$bundle$contents/Info.plist"
    verify_executable "$bundle$executables/$target" "$arch" "$mach_platform" "$minimum"
    verify_device_family "$plist" "$families"
    [[ $(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionPointIdentifier' \
        "$plist") == "com.apple.networkextension.$point" ]]
    [[ $(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionPrincipalClass' \
        "$plist") == "$target.$principal" ]]
}

verify_tunnel_system_extension() {
    local derived=$1 arch=$2 minimum=$3 version
    local id=org.gnunet.sdk.link-probe.tunnel-system group=ABCDE12345.org.gnunet.sdk.link-probe
    local bundle="$derived/Build/Products/Debug/$id.systemextension"
    local plist="$bundle/Contents/Info.plist"
    xcodebuild -project "$consumer/Consumer.xcodeproj" -scheme TunnelSystemExtension -configuration Debug \
        -sdk macosx -destination 'generic/platform=macOS' -derivedDataPath "$derived" \
        -jobs "${GNUNET_APPLE_BUILD_JOBS:-1}" ARCHS="$arch" CODE_SIGNING_ALLOWED=NO \
        GNUNET_TUNNEL_APP_GROUP="$group" build </dev/null 2>&1 \
        | tee "$consumer/links/macos-system-extension-$arch.log"
    verify_executable "$bundle/Contents/MacOS/$id" "$arch" MACOS "$minimum"
    [[ $(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist") == "$id" ]]
    [[ $(/usr/libexec/PlistBuddy -c 'Print :CFBundlePackageType' "$plist") == SYSX ]]
    version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist")
    [[ -n $version ]]
    [[ -n $(/usr/libexec/PlistBuddy -c 'Print :NSSystemExtensionUsageDescription' "$plist") ]]
    [[ $(/usr/libexec/PlistBuddy -c 'Print :NetworkExtension:NEMachServiceName' "$plist") == "$group.packet-tunnel.$version" ]]
    [[ $(/usr/libexec/PlistBuddy -c 'Print :NetworkExtension:NEProviderClasses:com.apple.networkextension.packet-tunnel' \
        "$plist") == TunnelSystemExtension.PacketTunnelProvider ]]
    record_link macos-system-extension macosx "$arch" '' "$minimum" - packet-tunnel-system-extension
}

record_link() {
    local profile=$1 sdk=$2 arch=$3 families=$4 minimum=$5 dns_minimum=$6 extensions=$7 version build
    version=$(xcrun --sdk "$sdk" --show-sdk-version)
    build=$(xcrun --sdk "$sdk" --show-sdk-build-version)
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$profile" "$sdk" "$arch" "$families" "$version" "$build" "$minimum" "$dns_minimum" "$extensions" \
        >> "$consumer/links/profiles.tsv"
}

prepare_simulator_runtime() {
    if "$install_runtimes"; then
        mkdir -p "$consumer/simulator"
        python3 -B "$fixture/run_simulator.py" prepare "$1" "$2" "$consumer/simulator/setup-runtime-$1.log"
    fi
}

selected_simulator() {
    if [[ $2 == arm64 && -n $simulator_profiles ]]; then
        awk -v sdk="$1" '$1 == sdk { print $2 }' <<< "$simulator_profiles"
    fi
}

simulator_apps=()
simulator_platforms=()
native_apps=()
native_profiles=()
mkdir "$consumer/links"
xcodebuild -version > "$consumer/xcode.txt"
while read -r profile arch minimum dns_minimum _; do
    [[ -n $profile ]] || continue
    sdk=$profile
    contents=
    executables=
    products="Debug-$profile"
    case "$profile" in
        iphonesimulator)
            destination='generic/platform=iOS Simulator'; families='1 2'
            mach_platform=IOSSIMULATOR ;;
        iphoneos)
            destination='generic/platform=iOS'; families='1 2'; mach_platform=IOS ;;
        xrsimulator)
            destination='generic/platform=visionOS Simulator'; families=7
            mach_platform=VISIONOSSIMULATOR ;;
        xros) destination='generic/platform=visionOS'; families=7; mach_platform=VISIONOS ;;
        appletvos)
            destination='generic/platform=tvOS'; families=3
            mach_platform=TVOS ;;
        appletvsimulator)
            destination='generic/platform=tvOS Simulator'; families=3
            mach_platform=TVOSSIMULATOR; simulator_platform=tvOS ;;
        maccatalyst)
            destination='generic/platform=macOS,variant=Mac Catalyst'; families=6
            sdk=macosx; contents=/Contents; executables=/Contents/MacOS; mach_platform=MACCATALYST ;;
        macosx)
            destination='generic/platform=macOS'; families=
            contents=/Contents; executables=/Contents/MacOS; mach_platform=MACOS; products=Debug ;;
        *) printf 'Unknown Apple SDK link profile: %s\n' "$profile" >&2; exit 2 ;;
    esac
    simulator_platform=$(selected_simulator "$sdk" "$arch")
    if [[ -n $simulator_platform ]]; then
        prepare_simulator_runtime "$simulator_platform" "$minimum"
    fi
    derived="$consumer/build-$profile-$arch"
    xcodebuild -project "$consumer/Consumer.xcodeproj" -scheme Consumer -configuration Debug \
        -sdk "$sdk" -destination "$destination" -derivedDataPath "$derived" -jobs "${GNUNET_APPLE_BUILD_JOBS:-1}" \
        ARCHS="$arch" CODE_SIGNING_ALLOWED=NO build </dev/null 2>&1 | tee "$consumer/links/$profile-$arch.log"
    app="$derived/Build/Products/$products/Consumer.app"
    plugins="$app$contents/PlugIns"
    verify_executable "$app$executables/Consumer" "$arch" "$mach_platform" "$minimum"
    verify_device_family "$app$contents/Info.plist" "$families"
    verify_extension "$plugins/TunnelProvider.appex" TunnelProvider packet-tunnel PacketTunnelProvider "$minimum"
    extensions=packet-tunnel
    if [[ $dns_minimum != - ]]; then
        verify_extension "$plugins/DnsProxyProvider.appex" DnsProxyProvider dns-proxy DnsProxyProvider "$dns_minimum"
        cmp "$consumer/DnsProxyProvider/dns.conf" "$plugins/DnsProxyProvider.appex/dns.conf"
        extensions='packet-tunnel dns-proxy'
    elif [[ -e "$plugins/DnsProxyProvider.appex" ]]; then
        printf 'Unexpected DNS Proxy extension for %s\n' "$profile" >&2
        exit 1
    fi
    record_link "$profile" "$sdk" "$arch" "$families" "$minimum" "$dns_minimum" "$extensions"
    if [[ "$profile" == macosx ]]; then
        verify_tunnel_system_extension "$derived" "$arch" "$minimum"
    fi
    if [[ -n $simulator_platform ]]; then
        simulator_apps+=("$app")
        simulator_platforms+=("$simulator_platform")
    fi
    if "$run_native" && [[ $arch == "$native_arch" && ( $profile == macosx || $profile == maccatalyst ) ]]; then
        native_apps+=("$app$executables/Consumer")
        native_profiles+=("$profile")
    fi
done <<< "$configurations"

if [[ -n $watch_profiles ]]; then
    while IFS=$'\t' read -r sdk arch destination mach_platform minimum; do
        simulator_platform=$(selected_simulator "$sdk" "$arch")
        if [[ -n $simulator_platform ]]; then
            prepare_simulator_runtime "$simulator_platform" "$minimum"
        fi
        derived="$consumer/build-$sdk-$arch"
        xcodebuild -project "$consumer/WatchConsumer/WatchConsumer.xcodeproj" -scheme WatchConsumer -configuration Debug \
            -sdk "$sdk" -destination "generic/platform=$destination" -derivedDataPath "$derived" \
            -jobs "${GNUNET_APPLE_BUILD_JOBS:-1}" ARCHS="$arch" WATCHOS_DEPLOYMENT_TARGET="$minimum" \
            CODE_SIGNING_ALLOWED=NO build </dev/null \
            2>&1 | tee "$consumer/links/$sdk-$arch.log"
        app="$derived/Build/Products/Debug-$sdk/WatchConsumer.app"
        verify_executable "$app/WatchConsumer" "$arch" "$mach_platform" "$minimum"
        verify_device_family "$app/Info.plist" 4
        record_link "$sdk" "$sdk" "$arch" 4 "$minimum" - ''
        if [[ -n $simulator_platform ]]; then
            simulator_apps+=("$app")
            simulator_platforms+=("$simulator_platform")
        fi
    done <<< "$watch_profiles"
fi

failed=0
if "$run_simulator"; then
    for index in "${!simulator_apps[@]}"; do
        python3 -B "$fixture/run_simulator.py" run "${simulator_apps[index]}" "$consumer" \
            --platform "${simulator_platforms[index]}" || failed=1
    done
fi
if "$run_native"; then
    mkdir "$consumer/native"
    for index in "${!native_apps[@]}"; do
        profile=${native_profiles[index]}
        python3 -B "$fixture/run_native.py" "$profile" "${native_apps[index]}" "$consumer/native/$profile" || failed=1
    done
fi
[[ $failed == 0 ]] || exit 1

receipt_args=("$consumer" "${expected_links[@]}")
if "$run_simulator"; then receipt_args+=(--run-simulator); fi
if "$run_native"; then receipt_args+=(--native-arch "$native_arch"); fi
if "$retain_replay"; then receipt_args+=(--replay-archive "$archive" "${archive_digest%% *}"); fi
python3 -B "$fixture/receipt.py" "${receipt_args[@]}"

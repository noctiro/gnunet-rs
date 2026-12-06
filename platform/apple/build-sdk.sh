#!/bin/sh
set -efu

usage() {
    printf 'Usage: %s [--all-platforms | [--intel-simulator] [--visionos] [--tvos] [--mac-catalyst] [--macos]] [--archive | --rust-targets | --link-profiles]\n' "$0"
    printf '       %s --gns-client [--archive]\n' "$0"
}

invalid_options() {
    usage >&2
    exit 2
}

product=node
groups=default
mode=
for option do
    case "$option" in
        --gns-client)
            [ "$product" = node ] || invalid_options
            product=gns-client; continue ;;
        --intel-simulator) group=intel ;;
        --visionos|--tvos|--mac-catalyst|--macos) group=${option#--} ;;
        --all-platforms) group=all ;;
        --archive|--rust-targets|--link-profiles)
            [ -z "$mode" ] || invalid_options
            mode=$option; continue ;;
        --help|-h) usage; exit 0 ;;
        *) invalid_options ;;
    esac
    case ",$groups," in
        *",all,"*|*",$group,"*) invalid_options ;;
    esac
    [ "$group" != all ] || [ "$groups" = default ] || invalid_options
    groups="$groups,$group"
done

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
apple="$repo/platform/apple"
output="$repo/target/apple"

begin_stage() {
    mkdir -p "$output"
    work=$(mktemp -d "$output/stage.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 1' HUP INT TERM
}

stage_gns_client() {
    mkdir "$1"
    cp "$apple/gns-client/Package.swift" "$1/"
    cp -R "$apple/gns-client/Sources" "$apple/gns-client/Tests" "$1/"
}

publish_package() {
    destination="$output/$2.${work##*.}"
    publishing="$work/publish"
    artifact=
    if [ "$mode" = --archive ]; then
        mkdir "$publishing"
        artifact="${1##*/}.zip"
        ditto -c -k --norsrc --keepParent "$1" "$publishing/$artifact"
    elif [ "$3" = keep-package-name ]; then
        mkdir "$publishing"
        artifact=${1##*/}
        mv "$1" "$publishing/"
    else
        publishing=$1
    fi
    mv "$publishing" "$destination"
    printf '%s\n' "$destination${artifact:+/$artifact}"
}

if [ "$product" = gns-client ]; then
    [ "$groups" = default ] || invalid_options
    case "$mode" in ''|--archive) ;; *) invalid_options ;; esac
    begin_stage
    package="$work/GNUnetGNSClient"
    stage_gns_client "$package"
    cp "$repo/LICENSE" "$package/"
    publish_package "$package" gns-client keep-package-name
    exit
fi

profiles() {
    # Rust target, platform, architecture, deployment variable, node and DNS floors.
    awk -v groups=",$groups," '
        index(groups, ",all,") || index(groups, "," $4 ",") {
            family = $4
            if (family == "default" || family == "intel") family = "ios"
            if (family == "macos" || family == "mac-catalyst") family = "mac"
            print $1, $2, $3, $5, $6, $7, family
        }
    ' "$apple/targets.tsv"
}

configurations=$(profiles)
case "$mode" in
    --rust-targets) printf '%s\n' "$configurations" | cut -d ' ' -f 1; exit ;;
    --link-profiles) printf '%s\n' "$configurations" | cut -d ' ' -f 2,3,5,6,7; exit ;;
esac

cd "$repo"
archive=libgnunet_node_sdk.a

installed=$(rustup target list --installed)
while read -r target _; do
    if ! printf '%s\n' "$installed" | grep -Fxq "$target"; then
        printf 'Install the missing Rust target with: rustup target add %s\n' "$target" >&2
        exit 1
    fi
done <<EOF
$configurations
EOF

begin_stage

build_archive() {
    log="$work/$1.log"
    if ! env SDKROOT="$2" "$3=$4" \
        cargo rustc --locked --release --lib --jobs "${GNUNET_APPLE_BUILD_JOBS:-1}" \
        --target-dir "$output/rust" --target "$1" --color never -p gnunet-node-sdk \
        -- --print native-static-libs </dev/null >"$log" 2>&1; then
        cat "$log" >&2
        exit 1
    fi
    if ! awk 'sub(/^note: native-static-libs: /, "") { print; found = 1; exit }
              END { if (!found) exit 1 }' "$log" >"$work/$1.libs"; then
        cat "$log" >&2
        printf 'The Rust compiler did not report native static link dependencies for %s.\n' "$1" >&2
        exit 1
    fi
}

link_item() {
    case "$2" in
        ''|*[!a-zA-Z0-9_.+-]*)
            printf 'Unexpected Apple native link dependency: %s\n' "$2" >&2
            exit 1 ;;
    esac
    printf '    link %s"%s"\n' "$1" "$2"
}

stage_headers() {
    mkdir -p "$1"
    headers="$repo/platform/sdk/include"
    cp "$headers/gnunet_node.h" "$1/"
    {
        sed '$d' "$apple/module.modulemap"
        if [ "$3" != - ]; then
            cp "$headers/gnunet_dns_proxy.h" "$1/"
            printf '    header "gnunet_dns_proxy.h"\n'
        fi
        libs=$(cat "$work/$2.libs")
        set -- $libs
        while [ "$#" -gt 0 ]; do
            case "$1" in
                -framework) link_item 'framework ' "${2:-}"; shift ;;
                -l*) link_item '' "${1#-l}" ;;
                *) printf 'Unexpected Apple native link option: %s\n' "$1" >&2; exit 1 ;;
            esac
            shift
        done
        printf '}\n'
    } >"$1/module.modulemap"
}

stage_library() {
    profile=$1
    case "$profile" in
        maccatalyst) sdk=macosx ;;
        *) sdk=$profile ;;
    esac
    sdkroot=$(xcrun --sdk "$sdk" --show-sdk-path)
    slices=$(printf '%s\n' "$configurations" | awk -v profile="$profile" '$2 == profile')
    primary=
    set --
    while read -r target _sdk _arch deployment_key deployment dns_deployment _family; do
        build_archive "$target" "$sdkroot" "$deployment_key" "$deployment"
        if [ -z "$primary" ]; then
            stage_headers "$work/$profile-headers" "$target" "$dns_deployment"
            primary=$target
        elif ! cmp -s "$work/$primary.libs" "$work/$target.libs"; then
            printf 'Slices for %s have different native link dependencies.\n' "$profile" >&2
            exit 1
        fi
        set -- "$@" "$output/rust/$target/release/$archive"
    done <<EOF
$slices
EOF
    if [ "$#" -eq 1 ]; then
        printf '%s\n' "$1"
    else
        mkdir "$work/$profile"
        merged="$work/$profile/$archive"
        xcrun lipo -create "$@" -output "$merged" >&2
        printf '%s\n' "$merged"
    fi
}

set --
link_profiles=$(printf '%s\n' "$configurations" | awk '!seen[$2]++ {print $2}')
# XCFramework platform variants have distinct ABIs even when they share an SDK or architecture.
for profile in $link_profiles; do
    library=$(stage_library "$profile")
    set -- "$@" -library "$library" -headers "$work/$profile-headers"
done

package="$work/GNUnetNode"
mkdir "$package"
cp "$apple/Package.swift" "$package/"
cp -R "$apple/Sources" "$package/"
stage_gns_client "$package/gns-client"
targets=$(printf '%s\n' "$configurations" | cut -d ' ' -f 1)
sh "$repo/platform/sdk/package-assets.sh" notices "$package" $targets >&2
if [ -e "$package/Sources/GNUnetNode/Resources/gnunet" ]; then
    printf 'Pass optional HELLO resources through GNUNET_BOOTSTRAP_HELLO_DIR instead of source-tree resources.\n' >&2
    exit 1
fi
if [ -n "${GNUNET_BOOTSTRAP_HELLO_DIR:-}" ]; then
    bash "$repo/tools/ci/stage-bootstrap-hellos.sh" "$GNUNET_BOOTSTRAP_HELLO_DIR" \
        "$package/Sources/GNUnetNode/Resources/gnunet"
fi
xcodebuild -create-xcframework "$@" -output "$package/GNUnetNodeNative.xcframework" >&2
publish_package "$package" sdk package-root

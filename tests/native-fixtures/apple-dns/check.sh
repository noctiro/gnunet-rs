#!/bin/sh
set -eu

work=$(mktemp -d "${TMPDIR:-/tmp}/gnunet-dns-check.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM

check() {
    program=$work/$1
    shift
    xcrun swiftc -j1 -module-cache-path "$work/module-cache" -parse-as-library "$@" -o "$program" && "$program"
}

status=0
check site-tcp-endpoint adapters/apple-dns-proxy/src/tcp/endpoint_interface.swift \
    adapters/apple-dns-proxy/tests/site_tcp_endpoint.swift || status=$?
check dns-startup-configuration -swift-version 6 platform/apple/Sources/GNUnetNode/DnsProxyConfiguration.swift \
    tests/native-fixtures/apple-dns/startup_configuration.swift || status=$?
exit "$status"

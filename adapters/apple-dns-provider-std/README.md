# Apple DNS provider host

This adapter runs the [DNS service](../dns-service-std/README.md#apple-application-flows)
inside an Apple NetworkExtension through the [native binding](../apple-dns-proxy/README.md).
Select `gnunet/official-apple-dns-provider` to use `gnunet::apple_dns_provider` on macOS,
iOS, iPadOS or visionOS.

## App extensions

Pass the original `controller::Controller` and the installation resource and
binary directories to `run_provider` on a worker thread outside Tokio. The
controller delivers native start, flow and stop callbacks. The worker returns
after service and flow retirement. The [Apple SDK](../../platform/apple/README.md)
exposes this session to the application extension.

## macOS system extensions

The `system-extension` feature adds `run_system_extension` for the
[signed provider executable](../../apps/gnunet-service-dns/macos/README.md).
It derives paths from the installed bundle, runs the NetworkExtension loop on
the main thread, and registers process termination on the service worker. Either
exit path wakes its peer; the main thread joins the worker before returning.

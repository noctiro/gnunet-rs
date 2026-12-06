# TUN host

Caller-driven Linux TUN, macOS utun, FreeBSD TUN and Windows Wintun packet sources. Device identity, packet loans, route effects and cleanup retain separate ownership.

## Interfaces

| Boundary | Reference |
| --- | --- |
| Device qualification | [Contract](API.md#device-ownership-and-provisioning) |
| Whole-packet I/O | [Contract](API.md#packet-io) |
| Route and address effects | [Contract](API.md#native-address-and-route-execution) |
| IPv6 readiness | [Contract](API.md#read-only-ipv6-readiness-observation) |
| Linux external helper | [Contract](API.md#linux-vpn-helper) |
| FreeBSD persistent devices | [Checkpoint recovery](RECOVERY.md) |
| Windows Wintun | [Native interface](WINDOWS.md) |

## Configuration and integration

See the [VPN](../../apps/gnunet-service-vpn/CONFIGURATION.md#device-selection)
and [EXIT](../../apps/gnunet-daemon-exit/CONFIGURATION.md#tun-and-routes)
device settings for installed services.

Enable `helper-process` on Linux to launch and retire an official VPN or EXIT
helper. Native devices and transferred descriptors use the base packet API.

## API documentation

```sh
cargo doc -p gnunet-tun-host --no-deps --open
```

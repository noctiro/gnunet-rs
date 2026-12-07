# Apple DNS Proxy site-local TCP fixture

From the repository root on macOS, run `sh tests/native-fixtures/apple-dns/check.sh`
to check endpoint routing and startup configuration in CI or locally.

Use [site_local_tcp.py](site_local_tcp.py) to identify which of two
isolated IPv6 sites receives a DNS-over-TCP connection. Set up two responder
hosts, each reachable over a different interface on the Apple device under
test. Assign the same site-local address on both sites. Provision, sign and
activate the DNS proxy separately; the fixture does not change system settings.
Use TCP port 53 for proxy qualification.

Set `[dns-rust] LOGLEVEL = DEBUG` and collect diagnostics separately. If
stderr is unavailable, set `LOGFILE` to a writable path you can retrieve.
Run one probe at a time and retain the `GNUNET_SITE_TCP_RELAY` receipt.

## Responders

On the two responder hosts, start the appropriate command and retain its
newline-delimited JSON output:

```sh
python3 tests/native-fixtures/apple-dns/site_local_tcp.py serve fec0::53 site-a
python3 tests/native-fixtures/apple-dns/site_local_tcp.py serve fec0::53 site-b
```

Wait for both `ready` events. A macOS responder can also use
`--interface NAME` to bind its listening socket. Keep each site's responder
reachable only over the intended lab path. The responder accepts one fixture
TXT query per connection and records `accept` before reading, `question`
after validation, and `answer` after writing. The last two events include
the unique query token and site marker.

## macOS client

Find the interface names and indices on the device under test:

```sh
python3 -c 'import socket; print(socket.if_nameindex())'
```

Record the name and index of site A's interface as `SITE_A_INTERFACE` and
`SITE_A_INDEX`, and site B's interface index as `SITE_B_INDEX`. The two
arguments deliberately disagree: `--interface` binds the source socket using
`IPV6_BOUND_IF`, while `--scope` sets the destination address's
`sin6_scope_id` independently.

```sh
python3 tests/native-fixtures/apple-dns/site_local_tcp.py query fec0::53 site-a \
  --interface "$SITE_A_INTERFACE" --scope "$SITE_B_INDEX"
```

Save stdout as the client log. For an unbound socket, omit `--interface`; for
an unscoped destination, omit `--scope`.

## App extension client

Install the signed [SDK consumer](../../../tools/ci/sdk-consumers/apple/README.md#dns-proxy-deployment)
on the managed iOS, iPadOS or visionOS device. Include it in the DNS Proxy
profile and allow local network access if prompted. Set the interface and scope
to values on the device itself. Generate the launch arguments on the development
Mac:

```sh
python3 tests/native-fixtures/apple-dns/site_local_tcp.py app-arguments fec0::53 site-a \
  --interface "$SITE_A_INTERFACE" --scope "$SITE_B_INDEX"
```

Use the signed consumer's bundle identifier. Append the printed arguments after
`--` in the launch command:

```sh
xcrun devicectl device process launch --terminate-existing --console \
  --device "$APPLE_DEVICE" "$CLIENT_BUNDLE_ID" --
```

Save the `GNUNET_SITE_TCP` client receipt, then end the console session. As in
the macOS client, `--interface` and `--scope` are independent. Both clients
submit native socket addresses, half-close after the query and require EOF
after the exact answer.

## Verify the probe evidence

Prove both paths are reachable first. For each attempt, save one client log and
a separate JSONL segment from each responder. Capture the provider's diagnostics
over the same interval, through the relay's retirement, from one provider
process. Retain all events in that interval, including accepts with no query
token. A segment from an idle responder can be empty.

```sh
python3 tests/native-fixtures/apple-dns/site_local_tcp.py verify client.log \
  --expect-marker site-a \
  --expect-client-binding "$SITE_A_INDEX" --expect-client-scope "$SITE_B_INDEX" \
  --provider provider.log --expect-route "$SITE_A_INDEX" application_before_open \
  --responder site-a site-a.jsonl --responder site-b site-b.jsonl
```

For refusal before upstream submission, use `--expect-refusal` and replace
`--expect-route` with `--expect-provider-error` and the expected error class,
such as `unsupported` for a missing interface. Check the accompanying warning
from the same flow for the exact refusal cause. The client must receive a socket
error at `connect`, `send`, or `read` and neither responder can accept a connection.
Use packet captures when proving no SYN was sent.

Use `0` for an unbound client or unspecified scope. The verifier matches one
relay receipt to the route and framed query and answer. Without `--provider`,
the result establishes client and responder behavior only.

## Route and failure cases

Start with `APPLE_SITE_LOCAL_TCP_INTERFACE` set to site B's interface on the
device. Use the same target address for all rows, and match each result to its
provider receipt. Run separately on macOS, iOS, iPadOS and visionOS.

| App interface | Destination scope | Expected site and provider authority |
| --- | --- | --- |
| A | B | A, `application_before_open` or `application_after_open`. |
| None | A | A, `flow_before_open`, `flow_after_open`, `endpoint_interface` or `address_scope`. |
| None | None | B, `configured_default`, if the SDK supplied no route. If it supplied one, check that its route wins and record the default case as unexercised. |

Use `url_zone` for an unbound flow when the provider received a URL with a
native zone. An application-bound flow with a URL zone should reach only the
application's site and report its binding, just as for a scoped address.

Then remove the configured default and rerun the last row. Expected refusal
requires the provider's missing-interface diagnostic and no connection on
either site. If the OS supplies an interface, this run does not exercise
refusal. A loopback IPC listener or a loopback-only probe is not a second site
and cannot establish site selection or refusal before upstream connection.

For a forwarding failure, keep B available and run A with `--reply-delay 10`.
Set `NATIVE_TCP_IDLE_TIMEOUT = 5 s`, below the client's 15-second deadline.
Bind the probe to A and wait for its `question` token. Remove A's link before
idle expiry to test link loss, or keep it up to test idle expiry:

```sh
python3 tests/native-fixtures/apple-dns/site_local_tcp.py verify client.log \
  --expect-forward-failure site-a \
  --expect-client-binding "$SITE_A_INDEX" --expect-client-scope "$SITE_B_INDEX" \
  --provider provider.log --expect-route "$SITE_A_INDEX" application_before_open \
  --expect-provider-error timed_out \
  --responder site-a site-a.jsonl --responder site-b site-b.jsonl
```

Keep both responder logs through the delay and any pending accepts. A must
receive the full query, B must see no connection, and the client must report a
native read error. For link loss, check the warning from that flow for the
actual cause; the idle timer alone cannot establish link loss.

# Four-participant CONSENSUS comparison

Link `consensus_client.c` against the official CONSENSUS, CORE, TRANSPORT
application and util libraries. Prepare four directly connected nodes and
start one caller per node under the [multi-node process budget](README.md#multi-node-process-budgets).

```sh
/ABS/consensus_client -c /ABS/node.conf -L ERROR ROLE PID0_52 PID1_52 PID2_52 PID3_52 SID_HEX128 START_US DEADLINE_US
```

## Inputs and deadlines

Give the four callers distinct roles `0`–`3` and the same ordered list of peer
identities, 128-character hexadecimal SID and absolute GNUnet microsecond
timestamps. Use a future start and a deadline after it, at most 180 seconds
ahead at admission. For example, start in 40 seconds and set the deadline
130 seconds after that. Leave time for the callers to connect, insert both
values and call conclude before the start. The caller has a 200-second native
alarm; the supervisor still enforces its original process deadline.

Each caller must see the expected CORE identity and all three remote peers
live at `CORE_READY` before `SESSION_OPEN`, with no peer loss during the
session. It inserts a common and a role-specific 16-byte value in that order.
`CLIENT_QUEUE_HANDOFF` records local API admission; the `ELEMENT` and
`CONCLUDED` events establish agreement. Passing requires both handoffs, a
timely `CONCLUDE_SUBMITTED`, exactly the other three roles' values, and
`END ... passed=yes handoffs=2 unique=3 ... concluded=yes` with exit status 0
from every caller.

This profile uses type 0 because the pinned C API omits the INSERT type
assignment and RECEIVED type byte-order conversion. It covers all four
participants present throughout the session.

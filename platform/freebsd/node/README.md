# GNUnet node with FreeBSD rc.d

Install the prefix at its configured path (default `/usr/local`). Create a
non-login `gnunet` user and group for the staged `gnunet_node` rc.d service.

## Install and run

As root, from the directory containing the staged rc.d script:

```sh
install -d -o root -g wheel -m 0755 /usr/local/etc/rc.d /var/db/gnunet-node
install -d -o gnunet -g gnunet -m 0700 \
  /var/db/gnunet-node/state /var/db/gnunet-node/ipc
install -o root -g wheel -m 0555 gnunet_node /usr/local/etc/rc.d/
sysrc gnunet_node_enable=YES
service gnunet_node start
```

The packaged profile dials outbound TCP and loads any trusted HELLOs from the
staged bootstrap directory. Set `gnunet_node_args` in root-controlled
`rc.conf(5)` to customize arguments. Include the chosen peer mode in the
replacement along with any explicit configuration or DNS settings. For example:

```sh
gnunet_node_args="--tcp-dual-stack 2086 --udp4-bind 0.0.0.0:2086 --udp6-bind '[::]:2086'"
```

Preserve the state directory across upgrades.

The [embedded Resolver](../../../apps/gnunet-node/README.md#query-the-embedded-resolver)
uses `/var/db/gnunet-node/ipc/resolver` in this recipe.

## Lifecycle

`service gnunet_node status` checks the supervisor using its locked,
root-owned PID file. `service gnunet_node stop` sends SIGTERM to that
supervisor, which forwards it to its child and exits after the child. The
node's `READY` and `STOPPED` messages and diagnostics go to syslog with the tag
`gnunet-node`.

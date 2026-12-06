# GNUnet node with systemd

Create the `gnunet` system user and group before loading the staged service.
Install the prefix at its configured path (default `/usr/local`). Systemd
creates `/var/lib/gnunet-node` and `/run/gnunet-node`; keep the former across
upgrades.

## Install and run

From the directory containing the staged service file:

```sh
sudo install -o root -g root -m 0644 gnunet-node.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gnunet-node.service
journalctl -u gnunet-node.service
```

The packaged profile dials outbound TCP and loads any trusted HELLOs from the
staged bootstrap directory. To select a different data directory containing a
`hellos` subdirectory, override `Environment=GNUNET_BOOTSTRAP_DATA=/absolute/path`
in an administrator-owned systemd drop-in. To change the node arguments, use a
drop-in with an empty `ExecStart=` followed by the complete replacement
`ExecStart=`. Preserve the leading `--systemd` and both private directory
options.

The [embedded Resolver](../../../apps/gnunet-node/README.md#query-the-embedded-resolver)
uses `/run/gnunet-node/resolver` in this recipe.

## Lifecycle

`systemctl start` waits for the node's readiness barrier. For shutdown use
`sudo systemctl stop gnunet-node.service`. The manager sends SIGTERM and allows
the node up to 30 seconds to retire. The journal includes service transitions,
the node's `READY` and `STOPPED` messages, and process diagnostics. Increase
the corresponding unit timeout if you increase the node's startup or drain
budget.

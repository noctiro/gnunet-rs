# Run GNUnet as a Windows service

The Windows executable supports one own-process Service Control Manager (SCM)
service named `gnunet-node`.

## Install and configure

Install the staged `bin/gnunet-node.exe` and data under an administrator-owned
installation prefix. Use a dedicated non-administrator account with **Log on as
a service**. Create distinct, short absolute state and IPC directories on the
local system. Set their owner to the service account and restrict their DACLs to
that account, SYSTEM and Administrators. Keep the parent namespace protected
against replacement by other users. For existing state, preserve the original
account, ownership and key files.

In elevated PowerShell, run the installed registration script with the
service account and provisioned paths. It registers the executable from the
same installation and selects outbound TCP peering by default.

```powershell
$prefix = 'C:\Program Files\GNUnet'
$account = Get-Credential "$env:COMPUTERNAME\gnunet"
& "$prefix\share\gnunet\service\register-gnunet-node.ps1" `
    -StateDirectory 'C:\ProgramData\GNUnet\state' `
    -IpcDirectory 'C:\ProgramData\GNUnet\run' -Credential $account
```

`-BootstrapDataDirectory` overrides the installation's `share\gnunet` directory
for bundled `hellos`. Use `-NodeArguments` to pass options individually, for
example `@('--outbound-tcp', '--config', 'C:\ProgramData\GNUnet\node.conf')`.
For a listening node, replace `--outbound-tcp` with a TCP bind and one or both
UDP binds as described in the [node options](../../../apps/gnunet-node/README.md).
Configure Windows Firewall separately for the selected
binds.

The [embedded Resolver](../../../apps/gnunet-node/README.md#query-the-embedded-resolver)
uses `C:\ProgramData\GNUnet\run\resolver` in this recipe.

The NAT reversal helpers use the service's existing token. Enable the helper
directory option only for a deployment with permission to open Winsock raw
sockets. The dedicated non-administrator example uses ordinary NAT discovery.
[Winsock raw-socket permissions](https://learn.microsoft.com/windows/win32/winsock/tcp-ip-raw-sockets-2)

## Operate

```powershell
Start-Service gnunet-node
Get-Service gnunet-node
Stop-Service gnunet-node
```

SCM shows `StartPending` until the node reports readiness. Stop requests and
system shutdown notifications begin ordered retirement. SCM shows `Stopped`
after the node and its native subscriptions have retired. Windows can enforce
its own limit during system shutdown. Use `--startup-timeout-ms` and
`--drain-timeout-ms` to set the startup and TRANSPORT drain budgets.

Check the System log for the SCM result. The Application log source
`gnunet-node` records the node's public readiness (event 2), retirement
(event 3), and failures (event 1). The first event property contains the
message. After stopping the service, unregister it with
`sc.exe delete gnunet-node`. Persistent state remains in the selected directory.
[SCM status values](https://learn.microsoft.com/windows/win32/api/winsvc/ns-winsvc-service_status)

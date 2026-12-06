# Exercise the candidate archive as a limited Windows service on a disposable runner.
param([Parameter(Mandatory)][string]$Archive)
$ErrorActionPreference = 'Stop'

$name = 'gnunet-node'
$admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$localService = [Security.Principal.SecurityIdentifier]::new('S-1-5-19')
$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (!$principal.IsInRole($admin)) {
    throw 'The candidate service check requires an elevated disposable runner.'
}
if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
    throw "Service $name already exists."
}

function Set-ProbeDirectoryAcl($Path, $Owner, $ServiceAccess) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @($admin, $system, $localService)) {
        $rights = if ($sid -eq $localService) { $ServiceAccess } else { 'FullControl' }
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid, $rights, 'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
    & "$env:SystemRoot\System32\icacls.exe" $Path /setowner "*$Owner"
    if ($LASTEXITCODE -ne 0 -or
        (Get-Acl -LiteralPath $Path).GetOwner([Security.Principal.SecurityIdentifier]) -ne $Owner) {
        throw "Could not set the candidate directory owner: $Path."
    }
}

function Invoke-ServiceControl {
    & "$env:SystemRoot\System32\sc.exe" @args
    if ($LASTEXITCODE -ne 0) {
        throw "sc.exe $($args[0]) failed with exit code $LASTEXITCODE."
    }
}

function Get-ProbeEvent($XPath) {
    $query = [Diagnostics.Eventing.Reader.EventLogQuery]::new('Application', 'LogName', $XPath)
    $query.ReverseDirection = $true
    $reader = [Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    try {
        $record = $reader.ReadEvent()
        if ($null -ne $record) {
            try {
                $value = if ($record.Properties.Count -gt 0) { $record.Properties[0].Value }
                [PSCustomObject]@{ Id = $record.RecordId; Value = $value }
            } finally {
                $record.Dispose()
            }
        }
    } finally {
        $reader.Dispose()
    }
}

function Wait-ProbeEvent($EventId, $After) {
    $xpath = "*[System[Provider[@Name='gnunet-node'] and EventID=$EventId and EventRecordID > $After]]"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt 40) {
        $event = Get-ProbeEvent $xpath
        if ($null -ne $event) { return $event }
        Start-Sleep -Milliseconds 250
    }
    throw "Timed out waiting for gnunet-node Application event $EventId after $After."
}

$Archive = (Resolve-Path -LiteralPath $Archive).ProviderPath
$root = Join-Path $env:ProgramData ("gnn-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$installation = Join-Path $root 'Installed node'
$prefix = Join-Path $installation 'gnunet-node'
New-Item -ItemType Directory -Path $root | Out-Null
$installed = $false
$controller = [ServiceProcess.ServiceController]::new($name)
$wait = [TimeSpan]::FromSeconds(45)
try {
    Set-ProbeDirectoryAcl $root $admin 'ReadAndExecute'
    Expand-Archive -LiteralPath $Archive -DestinationPath $installation
    $binary = Join-Path $prefix 'bin\gnunet-node.exe'
    # The CLI bootstrap option takes precedence over the configuration switch.
    $bootstrap = Join-Path $root 'bootstrap'
    [IO.Directory]::CreateDirectory((Join-Path $bootstrap 'hellos')) | Out-Null
    $config = Join-Path $root 'offline.conf'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'probe.conf') -Destination $config
    $state = Join-Path $root 'state'
    $ipc = Join-Path $root 'ipc'
    foreach ($directory in @($state, $ipc)) {
        New-Item -ItemType Directory -Path $directory | Out-Null
        Set-ProbeDirectoryAcl $directory $localService 'FullControl'
    }
    Write-Output 'Probing service lifecycle with an empty HELLO directory and DNS disabled'
    $credential = [PSCredential]::new('NT AUTHORITY\LocalService', [Security.SecureString]::new())
    & (Join-Path $prefix 'share\gnunet\service\register-gnunet-node.ps1') `
        -StateDirectory $state -IpcDirectory $ipc -Credential $credential `
        -BootstrapDataDirectory $bootstrap -NodeArguments @('--outbound-tcp', '--no-dns', '--config', $config)
    $installed = $true
    $original = $null
    for ($i = 0; $i -lt 2; $i++) {
        $cursor = (Get-ProbeEvent '*').Id ?? 0
        Invoke-ServiceControl start $name
        $controller.WaitForStatus('Running', $wait)
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($service.State -ne 'Running' -or $service.ProcessId -lt 1) {
            throw 'SCM did not report the original running node process.'
        }
        $node = Get-Process -Id $service.ProcessId
        try {
            $null = $node.Handle
            if ($node.Path -ine $binary) {
                throw "SCM launched '$($node.Path)' instead of the extracted node '$binary'."
            }
            $event = Wait-ProbeEvent 2 $cursor
            $line = $event.Value
            if ($line -cnotmatch '^READY ([0-9a-f]{64}) tcp=none udp=none$' -or
                $Matches[1] -eq ('0' * 64) -or ($original -and $Matches[1] -cne $original)) {
                throw "Invalid service readiness or peer identity: $line"
            }
            $original = $Matches[1]
            if (!(Get-ChildItem -LiteralPath $ipc -Filter 'pils' -Force)) {
                throw 'The ready service did not open its private PILS endpoint.'
            }
            Write-Output $line

            Invoke-ServiceControl stop $name
            $controller.WaitForStatus('Stopped', $wait)
            if (!$node.WaitForExit([int]$wait.TotalMilliseconds) -or $node.ExitCode -ne 0) {
                throw 'The original node process did not retire cleanly.'
            }
        } finally {
            $node.Dispose()
        }
        $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
        if ($service.State -ne 'Stopped' -or $service.ProcessId -ne 0 -or
            $service.ExitCode -ne 0 -or $service.ServiceSpecificExitCode -ne 0) {
            throw 'SCM reported an unsuccessful service exit.'
        }
        $event = Wait-ProbeEvent 3 $event.Id
        if ($event.Value -cne 'STOPPED' -or (Get-ChildItem -LiteralPath $ipc -Force)) {
            throw 'The service did not report retirement and remove its IPC endpoints.'
        }
        Write-Output 'STOPPED'
    }
} finally {
    try {
        if ($installed) {
            $controller.Refresh()
            if ($controller.Status -eq 'StartPending') {
                $controller.WaitForStatus('Running', $wait)
            }
            if ($controller.Status -eq 'Running') {
                Invoke-ServiceControl stop $name
            }
            $controller.WaitForStatus('Stopped', $wait)
        }
    } finally {
        $controller.Dispose()
        if ($installed) { Invoke-ServiceControl delete $name }
    }
    if (Test-Path -LiteralPath $installation) {
        Remove-Item -LiteralPath $installation -Recurse -Force
    }
    # The hosted VM retires the remaining service-owned key and database.
    # Do not change their private ACLs or include them in the candidate artifact.
}

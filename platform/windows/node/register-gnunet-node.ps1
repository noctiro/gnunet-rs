#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$StateDirectory,
    [Parameter(Mandatory)][string]$IpcDirectory,
    [Parameter(Mandatory)][PSCredential]$Credential,
    [string]$BootstrapDataDirectory,
    [string[]]$NodeArguments = @('--outbound-tcp')
)
$ErrorActionPreference = 'Stop'

function Get-DirectoryPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path
    if ($item -isnot [IO.DirectoryInfo]) { throw "Expected an existing directory: $Path" }
    $item.FullName
}

function ConvertTo-WindowsArgument([string]$Value) {
    # SCM stores one command line. Preserve quotes and any slashes before a quote.
    '"' + ($Value -creplace '(\\*)"', '$1$1\"' -creplace '(\\+)\z', '$1$1') + '"'
}

$prefix = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$binary = Join-Path $prefix 'bin\gnunet-node.exe'
if (!(Test-Path -LiteralPath $binary -PathType Leaf)) { throw "Missing node executable: $binary" }
if (!$PSBoundParameters.ContainsKey('BootstrapDataDirectory')) {
    $BootstrapDataDirectory = Join-Path $prefix 'share\gnunet'
}
$state = Get-DirectoryPath $StateDirectory
$ipc = Get-DirectoryPath $IpcDirectory
if ($state -ieq $ipc) { throw 'State and IPC directories must be distinct.' }
$bootstrap = Get-DirectoryPath $BootstrapDataDirectory
$arguments = @($binary, '--windows-service', '--state-directory', $state, '--ipc-directory', $ipc,
              '--bootstrap-data-directory', $bootstrap) + $NodeArguments
$imagePath = ($arguments | ForEach-Object { ConvertTo-WindowsArgument $_ }) -join ' '
New-Service -Name 'gnunet-node' -DisplayName 'GNUnet node' -BinaryPathName $imagePath `
    -Credential $Credential -StartupType Manual | Out-Null

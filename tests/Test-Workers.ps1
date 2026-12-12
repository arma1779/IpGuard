<#
.SYNOPSIS
    Runs the real FastWorker/SlowWorker from IpGuard.ps1 for a few seconds WITHOUT admin rights and
    without touching the firewall, proxy or DNS: those functions are replaced by stubs that only record calls.
    Uses your real tunnel and network, so the VPN should be connected.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tests\Test-Workers.ps1
    powershell -ExecutionPolicy Bypass -File .\tests\Test-Workers.ps1 -ConfigPath .\my-test-config.json
#>
param(
    [string]$ConfigPath = (Join-Path (Split-Path $PSScriptRoot -Parent) 'config.json'),
    [int]$Seconds = 20
)

$root = Split-Path $PSScriptRoot -Parent
$work = Join-Path $env:TEMP 'IpGuard-test'
New-Item -ItemType Directory -Force -Path $work | Out-Null

# Core copy with every system-changing function stubbed out (defined last, so they win)
$stubs = @'

function Enable-KillSwitch($Config) { Set-Content (Join-Path $PSScriptRoot 'armed.txt') 'x' }
function Set-TunnelRules($Config, [string[]]$Addresses, [bool]$Open) { $script:GuardSync.StubTunnelOpen = $Open }
function Set-TunnelOpen([bool]$Open) { $script:GuardSync.StubTunnelOpen = $Open }
function Restore-Firewall { Remove-Item (Join-Path $PSScriptRoot 'armed.txt') -ErrorAction SilentlyContinue }
function Test-KillSwitchArmed { Test-Path (Join-Path $PSScriptRoot 'armed.txt') }
function Stop-LeakingConnections($Config) { $script:GuardSync.StubKills++; 0 }
function Close-FirewallHoles { 0 }
function Get-PausedRuleCount { 0 }
function Disable-SystemProxy { $script:GuardSync.StubProxyOffCalls++ }
function Repair-TunnelDns($Config, $Tunnel) {
    [pscustomobject]@{ Changed = $false; Before = ''; Now = '(stub)' }
}
'@
$corePath = Join-Path $work 'IpGuard.Core.ps1'
Set-Content $corePath ((Get-Content (Join-Path $root 'IpGuard.Core.ps1') -Raw) + $stubs) -Encoding UTF8
Remove-Item (Join-Path $work 'armed.txt') -ErrorAction SilentlyContinue

# Pull the worker script blocks out of IpGuard.ps1 without running it
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'IpGuard.ps1'), [ref]$null, [ref]$null)
$blocks = @{}
$ast.FindAll({ param($a) $a -is [System.Management.Automation.Language.AssignmentStatementAst] -and $a.Left.Extent.Text -in '$FastWorker', '$SlowWorker' }, $true) |
    ForEach-Object { $t = $_.Right.Extent.Text; $blocks[$_.Left.Extent.Text] = $t.Substring(1, $t.Length - 2) }

$sync = [hashtable]::Synchronized(@{
    Log = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList)); LogSeq = 0
    Stop = $false; RestoreOnExit = $false; Command = $null; ForceLeakCheck = $false
    State = 'Starting'; Problems = @(); Blocked = $true; Paused = $false; Armed = $false
    PublicIp = $null; Geo = $null; PublicIPv6 = $null; Ipv6Leak = $false
    DnsServers = $null; DnsLeak = $false; DnsLeakText = ''; DnsTesting = $false
    TunnelExists = $false; TunnelUp = $false; RouteOk = $false; TunnelAddrs = ''
    Heartbeat = Get-Date; Fatal = $null
})
$workers = foreach ($name in '$FastWorker', '$SlowWorker') {
    $ps = [powershell]::Create(); $ps.Runspace = [runspacefactory]::CreateRunspace(); $ps.Runspace.Open()
    [void]$ps.AddScript($blocks[$name]).AddArgument($sync).AddArgument($corePath).AddArgument($ConfigPath)
    [pscustomobject]@{ Name = $name; PS = $ps; Handle = $ps.BeginInvoke() }
}

$sw = [Diagnostics.Stopwatch]::StartNew()
while ($sw.Elapsed.TotalSeconds -lt $Seconds -and -not $sync.LastDnsCheck) { Start-Sleep -Milliseconds 250 }
"--- after $([int]$sw.Elapsed.TotalSeconds)s"
'State={0} Blocked={1} Armed={2} TunnelOpen={3} Fatal={4}' -f $sync.State, $sync.Blocked, $sync.Armed, $sync.StubTunnelOpen, $sync.Fatal
'Tunnel exists={0} up={1} route={2} addrs={3}' -f $sync.TunnelExists, $sync.TunnelUp, $sync.RouteOk, $sync.TunnelAddrs
'IP={0} Country={1} ({2})  Problems={3}' -f $sync.PublicIp, $sync.Geo.CountryName, $sync.Geo.Country, ($sync.Problems -join '; ')
'IPv6={0} leak={1}   DNS leak={2} servers={3}' -f $sync.PublicIPv6, $sync.Ipv6Leak, $sync.DnsLeak, (@($sync.DnsServers | ForEach-Object { "$($_.Ip)/$($_.Country)" }) -join ' ')
'ProxyOffCalls={0} ConnectionKills={1}' -f $sync.StubProxyOffCalls, $sync.StubKills
"--- events:"; $sync.Log

# Exit path must restore the firewall (the stub removes armed.txt)
$sync.RestoreOnExit = $true; $sync.Stop = $true
$t = [Diagnostics.Stopwatch]::StartNew()
while ($t.Elapsed.TotalSeconds -lt 10 -and -not $workers[0].Handle.IsCompleted) { Start-Sleep -Milliseconds 100 }
"--- fast worker stopped: $($workers[0].Handle.IsCompleted); firewall restored: $(-not (Test-Path (Join-Path $work 'armed.txt')))"
foreach ($w in $workers) { $e = @($w.PS.Streams.Error); if ($e.Count) { "$($w.Name) errors: $($e -join ' | ')" } }

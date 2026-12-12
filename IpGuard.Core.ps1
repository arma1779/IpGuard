# IpGuard.Core.ps1 - shared functions used by the window, its background workers and the CLI modes.

Add-Type -AssemblyName System.Net.Http
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if (-not ('IpGuardNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class IpGuardNative {
    [StructLayout(LayoutKind.Sequential)]
    public struct MIB_TCPROW {
        public uint dwState; public uint dwLocalAddr; public uint dwLocalPort;
        public uint dwRemoteAddr; public uint dwRemotePort;
    }
    [DllImport("iphlpapi.dll")] public static extern int GetBestInterface(uint destAddr, out uint bestIfIndex);
    [DllImport("iphlpapi.dll")] public static extern int SetTcpEntry(ref MIB_TCPROW row);
    [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
    [DllImport("user32.dll")]   public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [StructLayout(LayoutKind.Sequential)]
    public struct INTERNET_PER_CONN_OPTION { public int dwOption; public IntPtr value; }
    [StructLayout(LayoutKind.Sequential)]
    public struct INTERNET_PER_CONN_OPTION_LIST {
        public int dwSize; public IntPtr pszConnection; public int dwOptionCount; public int dwOptionError; public IntPtr pOptions;
    }
    [DllImport("wininet.dll", EntryPoint = "InternetSetOptionW", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr hInternet, int option, IntPtr buffer, int length);

    // Same call Windows' proxy settings page makes: LAN connection -> "direct", then tell apps to reload
    public static bool SetDirectProxy() {
        var opt = new INTERNET_PER_CONN_OPTION { dwOption = 1 /*PER_CONN_FLAGS*/, value = new IntPtr(1) /*PROXY_TYPE_DIRECT*/ };
        IntPtr pOpt = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION)));
        Marshal.StructureToPtr(opt, pOpt, false);
        var list = new INTERNET_PER_CONN_OPTION_LIST {
            dwSize = Marshal.SizeOf(typeof(INTERNET_PER_CONN_OPTION_LIST)), pszConnection = IntPtr.Zero,
            dwOptionCount = 1, dwOptionError = 0, pOptions = pOpt };
        IntPtr pList = Marshal.AllocCoTaskMem(list.dwSize);
        Marshal.StructureToPtr(list, pList, false);
        bool ok = InternetSetOption(IntPtr.Zero, 75 /*PER_CONNECTION_OPTION*/, pList, list.dwSize);
        InternetSetOption(IntPtr.Zero, 39 /*SETTINGS_CHANGED*/, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, 37 /*REFRESH*/, IntPtr.Zero, 0);
        Marshal.FreeCoTaskMem(pOpt); Marshal.FreeCoTaskMem(pList);
        return ok;
    }
}
'@
}

$script:GuardGroup = 'IpGuard'
$script:StateFile  = Join-Path $PSScriptRoot 'ipguard.state.json'
# Not named $Sync: the workers dot-source this file into the scope that holds their own $sync param
$script:GuardSync  = $null
$script:LogPath    = $null
$script:Http       = $null
$script:GeoCache   = @{}

# ---------------------------------------------------------------- config / log

function Read-GuardConfig([string]$Path) {
    if (-not (Test-Path $Path)) {
        throw "Config not found: $Path`nCopy config.example.json to config.json next to IpGuard.ps1 and edit it (see README)."
    }
    $cfg = Get-Content $Path -Raw | ConvertFrom-Json
    $defaults = [ordered]@{
        AllowedIPs = @(); AllowedCountries = @(); TunnelInterface = 'xray_tun'; VpnApps = @()
        AllowLan = $false; AllowSystemDnsOutsideTunnel = $false
        FastCheckMs = 250; PublicIpCheckMs = 1000; FailuresBeforeBlock = 2; GoodChecksBeforeUnblock = 2
        LeakCheckSeconds = 30; DnsLeakCheckSeconds = 120; DnsLeakAction = 'Block'; KillConnectionsOnBlock = $true
        ManageSystemProxy = $true; TunnelDnsServers = @('1.1.1.1', '8.8.8.8')
        IpServices = @('https://1.1.1.1/cdn-cgi/trace', 'https://api.ipify.org', 'https://checkip.amazonaws.com', 'https://icanhazip.com')
        LogFile = 'ipguard.log'
    }
    foreach ($k in $defaults.Keys) {
        if ($null -eq $cfg.$k) { $cfg | Add-Member -NotePropertyName $k -NotePropertyValue $defaults[$k] -Force }
    }
    $cfg.AllowedCountries = @($cfg.AllowedCountries | ForEach-Object { ([string]$_).ToUpper() })
    if (-not $cfg.TunnelInterface) { throw 'TunnelInterface must be set in config.json (e.g. "xray_tun")' }
    return $cfg
}

function Initialize-GuardCore($Config, $SharedState) {
    $script:GuardSync = $SharedState
    if ($Config.LogFile) {
        $p = $Config.LogFile
        if (-not [IO.Path]::IsPathRooted($p)) { $p = Join-Path $PSScriptRoot $p }
        $script:LogPath = $p
    }
}

function Write-GuardLog([string]$Message, [string]$Level = 'INFO') {
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($script:LogPath) { try { Add-Content -Path $script:LogPath -Value $line } catch { } }
    if ($script:GuardSync) {
        [void]$script:GuardSync.Log.Add($line)
        while ($script:GuardSync.Log.Count -gt 300) { $script:GuardSync.Log.RemoveAt(0) }
        $script:GuardSync.LogSeq++
    } else {
        Write-Host $line
    }
}

# ---------------------------------------------------------------- HTTP (never through a system proxy, so we see the real route)

function Get-GuardHttp {
    if (-not $script:Http) {
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.UseProxy = $false
        $client = New-Object System.Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(4)
        $client.DefaultRequestHeaders.UserAgent.ParseAdd('IpGuard/2.0')
        $script:Http = $client
    }
    return $script:Http
}

function New-GuardRequest([string]$Url) {
    $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $Url)
    # A fresh connection every time: a kept-alive one could hide a route change
    $req.Headers.ConnectionClose = $true
    $req.Headers.CacheControl = New-Object System.Net.Http.Headers.CacheControlHeaderValue -Property @{ NoCache = $true }
    return $req
}

function Invoke-GuardHttp([string]$Url) {
    try {
        $resp = (Get-GuardHttp).SendAsync((New-GuardRequest $Url)).GetAwaiter().GetResult()
        if (-not $resp.IsSuccessStatusCode) { return $null }
        return $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    } catch { return $null }
}

function Start-PublicIpRequest([string]$Url) {
    return (Get-GuardHttp).SendAsync((New-GuardRequest $Url))
}

function Complete-PublicIpRequest($Task) {
    if ($Task.IsFaulted -or $Task.IsCanceled) { return $null }
    try {
        $resp = $Task.Result
        if (-not $resp.IsSuccessStatusCode) { return $null }
        return ConvertTo-IpString $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    } catch { return $null }
}

function ConvertTo-IpString([string]$Text) {
    if (-not $Text) { return $null }
    if ($Text -match '(?m)^ip=(\S+)') { $Text = $Matches[1] }   # Cloudflare /cdn-cgi/trace format
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($Text.Trim(), [ref]$ip)) { return $ip.ToString() }
    return $null
}

# ---------------------------------------------------------------- IP / country / leaks

function New-GeoInfo($Ip, $Code, $City, $Isp) {
    $code = ([string]$Code).ToUpper()
    $name = $code
    try { $name = ([Globalization.RegionInfo]::new($code)).EnglishName } catch { }
    [pscustomobject]@{ Ip = $Ip; Country = $code; CountryName = $name; City = $City; Isp = $Isp }
}

function Get-IpGeo([string]$Ip) {
    if (-not $Ip) { return $null }
    if ($script:GeoCache.ContainsKey($Ip)) { return $script:GeoCache[$Ip] }
    $geo = $null
    try {
        $j = Invoke-GuardHttp "https://ipwho.is/$Ip"
        if ($j) { $o = $j | ConvertFrom-Json; if ($o.success -and $o.country_code) { $geo = New-GeoInfo $Ip $o.country_code $o.city $o.connection.isp } }
    } catch { }
    if (-not $geo) {
        try {
            $j = Invoke-GuardHttp "https://ipinfo.io/$Ip/json"
            if ($j) { $o = $j | ConvertFrom-Json; if ($o.country) { $geo = New-GeoInfo $Ip $o.country $o.city $o.org } }
        } catch { }
    }
    if (-not $geo) {
        try {
            $j = Invoke-GuardHttp "https://api.country.is/$Ip"
            if ($j) { $o = $j | ConvertFrom-Json; if ($o.country) { $geo = New-GeoInfo $Ip $o.country '' '' } }
        } catch { }
    }
    if ($geo) { $script:GeoCache[$Ip] = $geo }
    return $geo
}

function Test-IpAllowed([string]$Ip, $Config) {
    $list = @($Config.AllowedIPs | Where-Object { $_ })
    if ($list.Count -eq 0) { return $true }
    foreach ($pattern in $list) { if ($Ip -like $pattern) { return $true } }
    return $false
}

function Test-CountryAllowed([string]$Code, $Config) {
    if (@($Config.AllowedCountries).Count -eq 0) { return $true }
    return ($Config.AllowedCountries -contains ([string]$Code).ToUpper())
}

function Get-PublicIPv6 {
    # Only answers if the machine has working IPv6 internet; with the kill switch it should not.
    return ConvertTo-IpString (Invoke-GuardHttp 'https://api6.ipify.org')
}

function Invoke-DnsLeakTest {
    # Same method as ipleak/dnsleaktest: resolve unique names, then ask which DNS servers asked for them.
    $id = Invoke-GuardHttp 'https://bash.ws/id'
    if (-not $id) { return $null }
    $id = $id.Trim()
    1..10 | ForEach-Object { try { [void][System.Net.Dns]::GetHostAddresses("$_.$id.bash.ws") } catch { } }
    $json = Invoke-GuardHttp "https://bash.ws/dnsleak/test/${id}?json"
    if (-not $json) { return $null }
    $items = $json | ConvertFrom-Json   # assign first: PS 5.1 pipes a JSON array as one object
    $servers = @($items | Where-Object { $_.type -eq 'dns' } | ForEach-Object {
        [pscustomobject]@{ Ip = $_.ip; Country = ([string]$_.country).ToUpper(); CountryName = $_.country_name; Org = $_.org }
    })
    return , $servers
}

# ---------------------------------------------------------------- tunnel / routing

function Get-TunnelInfo([string]$Name) {
    $nic = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.Name -eq $Name } | Select-Object -First 1
    $info = [pscustomobject]@{ Name = $Name; Exists = [bool]$nic; Up = $false; Index = -1; Addresses = @() }
    if ($nic) {
        $info.Up = ($nic.OperationalStatus -eq 'Up')
        $props = $nic.GetIPProperties()
        try { $info.Index = $props.GetIPv4Properties().Index } catch { }
        $info.Addresses = @($props.UnicastAddresses | ForEach-Object { $_.Address } |
            Where-Object { -not $_.IsIPv6LinkLocal } | ForEach-Object { $_.ToString() })
    }
    return $info
}

function Repair-TunnelDns($Config, $Tunnel) {
    # v2rayN can give the tunnel its own address (172.18.0.1) as DNS server. Nothing answers there, so
    # Windows silently uses the Wi-Fi/ISP DNS instead (a DNS leak). Point the tunnel at real servers;
    # queries to them go into the tunnel and xray resolves them through the VPN.
    $want = @($Config.TunnelDnsServers | Where-Object { $_ })
    $have = @()
    if ($Tunnel.Index -ge 0) {
        $have = @((Get-DnsClientServerAddress -InterfaceIndex $Tunnel.Index -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
    }
    $result = [pscustomobject]@{ Changed = $false; Before = ($have -join ', '); Now = ($have -join ', ') }
    if ($want.Count -eq 0 -or $Tunnel.Index -lt 0 -or ($have -join ',') -eq ($want -join ',')) { return $result }
    Set-DnsClientServerAddress -InterfaceIndex $Tunnel.Index -ServerAddresses $want
    Clear-DnsClientCache
    $result.Changed = $true; $result.Now = ($want -join ', ')
    return $result
}

function Test-RouteViaTunnel($Tunnel) {
    if ($Tunnel.Index -lt 0) { return $false }
    foreach ($dest in '1.1.1.1', '8.8.8.8') {
        $addr = [BitConverter]::ToUInt32([System.Net.IPAddress]::Parse($dest).GetAddressBytes(), 0)
        $idx = [uint32]0
        if ([IpGuardNative]::GetBestInterface($addr, [ref]$idx) -ne 0 -or $idx -ne $Tunnel.Index) { return $false }
    }
    return $true
}

# ---------------------------------------------------------------- system proxy
#
# v2rayN can also set the Windows system proxy (127.0.0.1:10808). Apps using it reach xray.exe over
# loopback, which the firewall cannot filter, so they would bypass the kill switch. TUN already carries
# all traffic, so while armed the guard keeps the system proxy off.

$script:InetSettingsKey = 'HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings'

function Get-SystemProxy {
    $enabled = [Microsoft.Win32.Registry]::GetValue($script:InetSettingsKey, 'ProxyEnable', 0)
    $server  = [Microsoft.Win32.Registry]::GetValue($script:InetSettingsKey, 'ProxyServer', '')
    $pac     = [Microsoft.Win32.Registry]::GetValue($script:InetSettingsKey, 'AutoConfigURL', '')
    $text = if ($pac) { "PAC $pac" } elseif ($enabled -eq 1) { [string]$server } else { '' }
    [pscustomobject]@{ On = ($enabled -eq 1) -or [bool]$pac; Text = $text }
}

function Disable-SystemProxy {
    $path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    Set-ItemProperty -Path $path -Name ProxyEnable -Value 0 -Type DWord -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $path -Name AutoConfigURL -ErrorAction SilentlyContinue
    [void][IpGuardNative]::SetDirectProxy()
}

# ---------------------------------------------------------------- firewall kill switch
#
# While armed: default outbound = Block on every profile. Allowed out:
#   - the VPN apps (any interface, they must reach the VPN server)
#   - DHCP
#   - traffic whose source is the tunnel's address  (rule IpGuard-Tunnel, ON only when verified)
#   - this guard + DNS through the tunnel (so it can keep checking while blocked)
# Every other enabled outbound ALLOW rule (Windows' built-in "Core Networking - DNS", Store apps, ...)
# is paused while armed, because each one would be a hole: e.g. the DNS rule let queries reach the ISP.
# Nothing else can use the real network, so a dropped tunnel cannot leak.

function Get-GuardProgramPath { (Get-Process -Id $PID).Path }

function Read-GuardState {
    $state = $null
    if (Test-Path $script:StateFile) { try { $state = Get-Content $script:StateFile -Raw | ConvertFrom-Json } catch { } }
    if (-not $state) {
        # Remember the original firewall profiles once, so they can be restored exactly
        $orig = @(Get-NetFirewallProfile | ForEach-Object {
            [pscustomobject]@{ Name = [string]$_.Name; Enabled = [string]$_.Enabled; DefaultOutboundAction = [string]$_.DefaultOutboundAction }
        })
        $state = [pscustomobject]@{ Profiles = $orig }
    }
    if ($null -eq $state.DisabledRules) { $state | Add-Member -NotePropertyName DisabledRules -NotePropertyValue @() -Force }
    return $state
}

function Save-GuardState($State) {
    ConvertTo-Json $State -Depth 4 | Set-Content $script:StateFile -Encoding UTF8
}

function Remove-GuardRules {
    foreach ($g in $script:GuardGroup, 'IpGuard-Block', 'IpGuard-Allow') {
        Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    }
}

function Close-FirewallHoles {
    # Pause every enabled outbound allow rule that is not ours; recorded first so a crash can't lose them
    $holes = @(Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
        Where-Object { $_.Group -notin $script:GuardGroup, 'IpGuard-Block', 'IpGuard-Allow' })
    if ($holes.Count -eq 0) { return 0 }
    $state = Read-GuardState
    $state.DisabledRules = @(@($state.DisabledRules) + @($holes | ForEach-Object { $_.Name }) | Select-Object -Unique)
    Save-GuardState $state
    $holes | Disable-NetFirewallRule -ErrorAction SilentlyContinue
    return $holes.Count
}

function Get-PausedRuleCount { @((Read-GuardState).DisabledRules).Count }

function Enable-KillSwitch($Config) {
    Save-GuardState (Read-GuardState)
    Remove-GuardRules
    $common = @{ Group = $script:GuardGroup; Direction = 'Outbound'; Action = 'Allow'; Profile = 'Any' }
    $i = 0
    foreach ($app in $Config.VpnApps) {
        $i++
        if (-not (Test-Path $app)) { Write-GuardLog "VPN app not found, skipping: $app" 'WARN'; continue }
        New-NetFirewallRule @common -Name "IpGuard-Vpn-$i" -DisplayName "IpGuard: allow VPN app $(Split-Path $app -Leaf)" -Program $app | Out-Null
    }
    New-NetFirewallRule @common -Name 'IpGuard-Dhcp' -DisplayName 'IpGuard: allow DHCP' -Service 'Dhcp' | Out-Null
    if ($Config.AllowLan) {
        New-NetFirewallRule @common -Name 'IpGuard-Lan' -DisplayName 'IpGuard: allow local network' -RemoteAddress 'LocalSubnet' | Out-Null
    }
    if ($Config.AllowSystemDnsOutsideTunnel) {
        New-NetFirewallRule @common -Name 'IpGuard-DnsAny' -DisplayName 'IpGuard: allow system DNS anywhere' -Service 'Dnscache' | Out-Null
    }
    Set-NetFirewallProfile -All -Enabled True -DefaultOutboundAction Block
    [void](Close-FirewallHoles)
}

function Set-TunnelRules($Config, [string[]]$Addresses, [bool]$Open) {
    $common = @{ Group = $script:GuardGroup; Direction = 'Outbound'; Action = 'Allow'; Profile = 'Any'; LocalAddress = $Addresses }
    $defs = @(
        @{ Name = 'IpGuard-Tunnel';      DisplayName = 'IpGuard: allow all traffic through VPN tunnel'; Extra = @{}; On = $Open }
        @{ Name = 'IpGuard-TunnelGuard'; DisplayName = 'IpGuard: allow IP checks through tunnel'; Extra = @{ Program = (Get-GuardProgramPath) }; On = $true }
        @{ Name = 'IpGuard-TunnelDns';   DisplayName = 'IpGuard: allow DNS through tunnel'; Extra = @{ Service = 'Dnscache' }; On = $true }
    )
    foreach ($d in $defs) {
        $extra = $d.Extra
        $enabled = if ($d.On) { 'True' } else { 'False' }
        Remove-NetFirewallRule -Name $d.Name -ErrorAction SilentlyContinue
        New-NetFirewallRule @common @extra -Name $d.Name -DisplayName $d.DisplayName -Enabled $enabled | Out-Null
    }
}

function Set-TunnelOpen([bool]$Open) {
    $enabled = if ($Open) { 'True' } else { 'False' }
    Set-NetFirewallRule -Name 'IpGuard-Tunnel' -Enabled $enabled -ErrorAction SilentlyContinue
}

function Restore-Firewall {
    if (Test-Path $script:StateFile) {
        try {
            $state = Get-Content $script:StateFile -Raw | ConvertFrom-Json
            foreach ($p in $state.Profiles) {
                Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled -DefaultOutboundAction $p.DefaultOutboundAction
            }
            $names = @($state.DisabledRules | Where-Object { $_ })
            if ($names.Count) { Enable-NetFirewallRule -Name $names -ErrorAction SilentlyContinue }
        } catch {
            Set-NetFirewallProfile -All -DefaultOutboundAction NotConfigured
        }
        Remove-Item $script:StateFile -ErrorAction SilentlyContinue
    }
    Remove-GuardRules
}

function Test-KillSwitchArmed { Test-Path $script:StateFile }

function Stop-LeakingConnections($Config) {
    # The firewall stops new connections; this drops already-open IPv4 TCP ones (except the VPN's own),
    # including apps' connections to the VPN's local proxy ports (loopback, which the firewall can't see)
    $vpnNames = @($Config.VpnApps | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_) })
    $vpnPids = @(Get-Process -Name $vpnNames -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    $proxyPorts = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $vpnPids -contains $_.OwningProcess } | ForEach-Object { $_.LocalPort } | Select-Object -Unique)
    $conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object {
        $_.LocalAddress -match '^\d+\.\d+\.\d+\.\d+$' -and $vpnPids -notcontains $_.OwningProcess -and
        ($_.RemoteAddress -notlike '127.*' -or $proxyPorts -contains $_.RemotePort)
    }
    $swap = { param($p) [uint32]((($p -band 0xFF) -shl 8) -bor (($p -shr 8) -band 0xFF)) }
    $n = 0
    foreach ($c in $conns) {
        $row = New-Object 'IpGuardNative+MIB_TCPROW'
        $row.dwState = 12   # MIB_TCP_STATE_DELETE_TCB
        $row.dwLocalAddr  = [BitConverter]::ToUInt32([System.Net.IPAddress]::Parse($c.LocalAddress).GetAddressBytes(), 0)
        $row.dwLocalPort  = & $swap $c.LocalPort
        $row.dwRemoteAddr = [BitConverter]::ToUInt32([System.Net.IPAddress]::Parse($c.RemoteAddress).GetAddressBytes(), 0)
        $row.dwRemotePort = & $swap $c.RemotePort
        if ([IpGuardNative]::SetTcpEntry([ref]$row) -eq 0) { $n++ }
    }
    return $n
}

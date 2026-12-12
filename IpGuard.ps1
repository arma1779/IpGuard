<#
.SYNOPSIS
    IpGuard - whole-system VPN kill switch with a status window.
    Internet is allowed only while: the VPN tunnel is up, all traffic routes through it,
    the public IP is in AllowedIPs, its country is in AllowedCountries, and no IPv6/DNS leak is found.

.EXAMPLE
    .\IpGuard.ps1                   # open the guard window (asks for admin)
    .\IpGuard.ps1 -Minimized        # start hidden in the tray (used at logon)
    .\IpGuard.ps1 -Mode Check       # read-only test of IP, country, tunnel, IPv6 and DNS leaks
    .\IpGuard.ps1 -Mode Install     # start automatically, minimized, at every logon
    .\IpGuard.ps1 -Mode Uninstall   # remove autostart, stop the guard, restore normal internet
    .\IpGuard.ps1 -Mode Unblock     # emergency: stop the guard and restore normal internet
    .\IpGuard.ps1 -Mode Status      # show firewall/autostart state
    .\IpGuard.ps1 -Mode AddCurrentIP
#>
param(
    [ValidateSet('Gui', 'Check', 'Status', 'Unblock', 'AddCurrentIP', 'Install', 'Uninstall')]
    [string]$Mode = 'Gui',
    [switch]$Minimized,
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'config.json')
)

$ErrorActionPreference = 'Stop'
$CorePath = Join-Path $PSScriptRoot 'IpGuard.Core.ps1'
. $CorePath
$TaskName = 'IpGuard'

function Test-Admin {
    $p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Firewall changes need admin: relaunch elevated (UAC prompt) for modes that change things
if (($Mode -in @('Gui', 'Unblock', 'Install', 'Uninstall')) -and -not (Test-Admin)) {
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Mode $Mode -ConfigPath `"$ConfigPath`""
    if ($Minimized) { $argList += ' -Minimized' }
    $argList = if ($Mode -eq 'Gui') { "-WindowStyle Hidden $argList" } else { "-NoExit $argList" }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    return
}

function Stop-OtherGuards {
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
        Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -like '*IpGuard.ps1*' -and $_.CommandLine -notmatch '-Mode (Check|Status|Unblock|Uninstall|Install|AddCurrentIP)' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

# ====================================================================== background workers

# Fast worker: tunnel/route every FastCheckMs, public IP every PublicIpCheckMs, owns the firewall.
$FastWorker = {
    param($sync, $corePath, $configPath)
    $ErrorActionPreference = 'Stop'
    . $corePath
    $cfg = Read-GuardConfig $configPath
    Initialize-GuardCore $cfg $sync

    $services = @($cfg.IpServices); $svcIndex = 0
    $blocked = $true; $paused = $false; $appliedAddrs = $null
    $pending = $null; $lastIpStart = [datetime]::MinValue; $forceIp = $true
    $ipFailures = 0; $goodStreak = 0; $lastTunnelUp = $null; $lastError = $null
    $lastHoleScan = Get-Date; $lastProxyLog = $null; $lastDnsFix = [datetime]::MinValue

    try {
        Enable-KillSwitch $cfg
        $sync.PausedRules = Get-PausedRuleCount
        Write-GuardLog "Kill switch armed - internet blocked until the connection is verified ($($sync.PausedRules) other outbound allow rules paused)" 'BLOCK'

        while (-not $sync.Stop) {
            try {
                $ipCheckedNow = $false

                $cmd = $sync.Command
                if ($cmd) {
                    $sync.Command = $null
                    switch ($cmd) {
                        'Pause'   { Restore-Firewall; $paused = $true; $appliedAddrs = $null
                                    Write-GuardLog 'Protection PAUSED by user - normal internet restored' 'WARN' }
                        'Resume'  { Enable-KillSwitch $cfg; $paused = $false; $blocked = $true; $goodStreak = 0; $forceIp = $true
                                    $sync.PausedRules = Get-PausedRuleCount
                                    Write-GuardLog 'Protection resumed - blocked until verified' 'BLOCK' }
                        'Recheck' { $forceIp = $true; $sync.ForceLeakCheck = $true }
                    }
                }

                if (-not $paused) {
                    # Keep the system proxy off: apps using it would reach xray over loopback, around the firewall
                    if ($cfg.ManageSystemProxy) {
                        $proxy = Get-SystemProxy
                        if ($proxy.On) {
                            Disable-SystemProxy
                            $sync.LastProxyOff = Get-Date
                            if (-not $lastProxyLog -or ((Get-Date) - $lastProxyLog).TotalSeconds -gt 60) {
                                Write-GuardLog "System proxy was ON ($($proxy.Text)) - turned it off; it lets apps bypass the kill switch" 'WARN'
                                $lastProxyLog = Get-Date
                            }
                            if ($blocked -and $cfg.KillConnectionsOnBlock) { [void](Stop-LeakingConnections $cfg) }
                        }
                    }
                    # Installers can add new allow rules at any time; pause those too
                    if (((Get-Date) - $lastHoleScan).TotalSeconds -ge 60) {
                        $n = Close-FirewallHoles
                        $lastHoleScan = Get-Date
                        if ($n) { $sync.PausedRules = Get-PausedRuleCount; Write-GuardLog "Paused $n new outbound allow rule(s)" 'WARN' }
                    }
                }

                # --- fast local checks
                $tun = Get-TunnelInfo $cfg.TunnelInterface
                $routeOk = $tun.Up -and (Test-RouteViaTunnel $tun)
                if ($tun.Up -ne $lastTunnelUp) {
                    if ($null -ne $lastTunnelUp) {
                        $lvl = if ($tun.Up) { 'INFO' } else { 'BLOCK' }
                        Write-GuardLog "VPN tunnel '$($cfg.TunnelInterface)' is $(if ($tun.Up) { 'UP' } else { 'DOWN' })" $lvl
                    }
                    $lastTunnelUp = $tun.Up; $forceIp = $true; $sync.ForceLeakCheck = $true
                    $lastDnsFix = [datetime]::MinValue   # a restarted tunnel comes back with v2rayN's DNS
                }
                if (-not $paused -and $tun.Up -and ((Get-Date) - $lastDnsFix).TotalSeconds -ge 5) {
                    $dns = Repair-TunnelDns $cfg $tun
                    $lastDnsFix = Get-Date
                    $sync.TunnelDns = $dns.Now
                    if ($dns.Changed) {
                        $before = if ($dns.Before) { $dns.Before } else { 'none' }
                        Write-GuardLog "Tunnel DNS was $before (not answering -> lookups went to the ISP); set to $($dns.Now)" 'WARN'
                        $forceIp = $true; $sync.ForceLeakCheck = $true
                    }
                }
                if (-not $paused -and $tun.Up -and $tun.Addresses.Count -gt 0) {
                    $key = $tun.Addresses -join ','
                    if ($key -ne $appliedAddrs) {
                        Set-TunnelRules $cfg $tun.Addresses (-not $blocked)
                        $appliedAddrs = $key; $forceIp = $true
                        Write-GuardLog "Tunnel address: $key"
                    }
                }

                # --- public IP (async, so the fast checks keep running)
                if ($pending -and $pending.IsCompleted) {
                    $ip = Complete-PublicIpRequest $pending
                    $pending = $null; $ipCheckedNow = $true
                    if ($ip) {
                        $ipFailures = 0
                        $sync.LastIpCheck = Get-Date
                        if ($ip -ne $sync.PublicIp) {
                            $geo = Get-IpGeo $ip
                            $sync.PublicIp = $ip; $sync.Geo = $geo
                            $where = if ($geo) { "$($geo.CountryName), $($geo.City) - $($geo.Isp)" } else { 'country unknown' }
                            Write-GuardLog "Public IP: $ip ($where)"
                        } elseif (-not $sync.Geo) {
                            $sync.Geo = Get-IpGeo $ip
                        }
                    } else {
                        $ipFailures++
                        if ($ipFailures -ge $cfg.FailuresBeforeBlock) { $sync.PublicIp = $null; $sync.Geo = $null }
                    }
                }
                $sinceLast = ((Get-Date) - $lastIpStart).TotalMilliseconds
                if (-not $pending -and ($forceIp -or $sinceLast -ge $cfg.PublicIpCheckMs)) {
                    $url = $services[$svcIndex % $services.Count]; $svcIndex++
                    $pending = Start-PublicIpRequest $url
                    $lastIpStart = Get-Date; $forceIp = $false
                }

                # --- decide
                $problems = New-Object System.Collections.Generic.List[string]
                if (-not $tun.Exists)  { $problems.Add("VPN tunnel '$($cfg.TunnelInterface)' not found (is v2rayN TUN mode on?)") }
                elseif (-not $tun.Up)  { $problems.Add('VPN tunnel is down') }
                elseif (-not $routeOk) { $problems.Add('Traffic is not routed through the VPN tunnel') }

                if ($ipFailures -ge $cfg.FailuresBeforeBlock) { $problems.Add('Cannot verify public IP') }
                elseif (-not $sync.PublicIp)                  { $problems.Add('Waiting for public IP check') }
                else {
                    if (-not (Test-IpAllowed $sync.PublicIp $cfg)) { $problems.Add("IP $($sync.PublicIp) is not in your allowed list") }
                    if (-not $sync.Geo) { $problems.Add("Country of $($sync.PublicIp) is unknown") }
                    elseif (-not (Test-CountryAllowed $sync.Geo.Country $cfg)) { $problems.Add("IP is in $($sync.Geo.CountryName), not an allowed country") }
                }
                if ($sync.Ipv6Leak) { $problems.Add("IPv6 leak: $($sync.PublicIPv6)") }
                if ($sync.DnsLeak -and $cfg.DnsLeakAction -eq 'Block') { $problems.Add("DNS leak: $($sync.DnsLeakText)") }

                if ($problems.Count -gt 0) {
                    $goodStreak = 0
                    if (-not $blocked) {
                        $blocked = $true
                        if (-not $paused) {
                            Set-TunnelOpen $false
                            if ($cfg.KillConnectionsOnBlock) { [void](Stop-LeakingConnections $cfg) }
                        }
                        Write-GuardLog "BLOCKED: $($problems -join '; ')" 'BLOCK'
                    }
                } else {
                    if ($ipCheckedNow) { $goodStreak++ }
                    if ($blocked -and $goodStreak -ge $cfg.GoodChecksBeforeUnblock) {
                        $blocked = $false
                        if (-not $paused) { Set-TunnelOpen $true }
                        Write-GuardLog "Verified $($sync.PublicIp) in $($sync.Geo.CountryName) - internet ON" 'OK'
                    }
                }

                # --- publish for the window
                $sync.TunnelExists = $tun.Exists; $sync.TunnelUp = $tun.Up; $sync.RouteOk = $routeOk
                $sync.TunnelAddrs = ($tun.Addresses -join ', ')
                $sync.Problems = $problems.ToArray(); $sync.Blocked = $blocked; $sync.Paused = $paused
                $sync.Armed = (-not $paused) -and (Test-KillSwitchArmed)
                $sync.ProxyManaged = $cfg.ManageSystemProxy -and -not $paused
                $sync.State = if ($paused) { 'Paused' } elseif ($blocked) { 'Blocked' } else { 'Protected' }
                $sync.Heartbeat = Get-Date
                $lastError = $null
            } catch {
                # Log a repeating error once, not every tick
                if ($_.Exception.Message -ne $lastError) { Write-GuardLog "Error: $($_.Exception.Message)" 'WARN' }
                $lastError = $_.Exception.Message
                Start-Sleep -Milliseconds 500
            }
            Start-Sleep -Milliseconds $cfg.FastCheckMs
        }
    } catch {
        $sync.Fatal = $_.Exception.Message
        Write-GuardLog "FATAL: $($_.Exception.Message)" 'BLOCK'
    } finally {
        if ($sync.RestoreOnExit) { Restore-Firewall; Write-GuardLog 'Guard stopped - normal internet restored' 'WARN' }
        else { Write-GuardLog 'Guard stopped - kill switch left armed (internet stays blocked)' 'WARN' }
    }
}

# Slow worker: IPv6 leak and DNS leak tests (they take seconds, so they run apart from the fast checks).
$SlowWorker = {
    param($sync, $corePath, $configPath)
    $ErrorActionPreference = 'Stop'
    . $corePath
    $cfg = Read-GuardConfig $configPath
    Initialize-GuardCore $cfg $sync
    $nextV6 = (Get-Date).AddSeconds(2); $nextDns = (Get-Date).AddSeconds(4)

    while (-not $sync.Stop) {
        try {
            if ($sync.ForceLeakCheck) { $sync.ForceLeakCheck = $false; $nextV6 = (Get-Date).AddSeconds(2); $nextDns = (Get-Date).AddSeconds(3) }

            if ((Get-Date) -ge $nextV6) {
                $v6 = Get-PublicIPv6
                $geo = $null; $leak = $false
                if ($v6) { $geo = Get-IpGeo $v6; $leak = -not ($geo -and (Test-CountryAllowed $geo.Country $cfg)) }
                if ($v6 -ne $sync.PublicIPv6) {
                    if ($v6) { Write-GuardLog "IPv6 reachable: $v6 $(if ($geo) { "($($geo.CountryName))" })" $(if ($leak) { 'BLOCK' } else { 'INFO' }) }
                    else { Write-GuardLog 'IPv6 not reachable (good - no IPv6 leak)' }
                }
                $sync.PublicIPv6 = $v6; $sync.Ipv6Geo = $geo; $sync.Ipv6Leak = $leak; $sync.LastV6Check = Get-Date
                $nextV6 = (Get-Date).AddSeconds($cfg.LeakCheckSeconds)
            }

            if ((Get-Date) -ge $nextDns) {
                $sync.DnsTesting = $true
                $servers = Invoke-DnsLeakTest
                $sync.DnsTesting = $false
                if ($servers -and $servers.Count -gt 0) {
                    $bad = @($servers | Where-Object { -not (Test-CountryAllowed $_.Country $cfg) })
                    $leak = $bad.Count -gt 0
                    if ($leak -ne $sync.DnsLeak -or -not $sync.LastDnsCheck) {
                        if ($leak) { Write-GuardLog "DNS LEAK: $(($bad | ForEach-Object { "$($_.Ip) ($($_.CountryName))" }) -join ', ')" 'BLOCK' }
                        else { Write-GuardLog "DNS OK: $($servers.Count) server(s), all in allowed countries" }
                    }
                    $sync.DnsServers = $servers; $sync.DnsLeak = $leak
                    $sync.DnsLeakText = ($bad | ForEach-Object { "$($_.Ip) ($($_.CountryName))" }) -join ', '
                    $sync.LastDnsCheck = Get-Date
                    $nextDns = (Get-Date).AddSeconds($(if ($leak) { 20 } else { $cfg.DnsLeakCheckSeconds }))
                } else {
                    $nextDns = (Get-Date).AddSeconds(15)   # test could not run (e.g. blocked/offline); retry soon
                }
            }
        } catch {
            $sync.DnsTesting = $false
            Write-GuardLog "Leak test error: $($_.Exception.Message)" 'WARN'
        }
        Start-Sleep -Milliseconds 300
    }
}

# ====================================================================== GUI

function Start-GuardGui {
    # Launching again replaces a running copy (picks up config/code changes). The firewall stays armed meanwhile.
    $mutex = New-Object System.Threading.Mutex($false, 'Global\IpGuardSingleInstance')
    $owned = $false
    try { $owned = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
    if (-not $owned) {
        Stop-OtherGuards
        try { $owned = $mutex.WaitOne(5000) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
        if (-not $owned) { return }
    }

    $hwnd = [IpGuardNative]::GetConsoleWindow()
    if ($hwnd -ne [IntPtr]::Zero) { [void][IpGuardNative]::ShowWindow($hwnd, 0) }

    $cfg = Read-GuardConfig $ConfigPath
    $sync = [hashtable]::Synchronized(@{
        Log = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList)); LogSeq = 0
        Stop = $false; RestoreOnExit = $false; Command = $null; ForceLeakCheck = $false
        State = 'Starting'; Problems = @(); Blocked = $true; Paused = $false; Armed = $false
        PublicIp = $null; Geo = $null; PublicIPv6 = $null; Ipv6Leak = $false
        DnsServers = $null; DnsLeak = $false; DnsLeakText = ''; DnsTesting = $false
        TunnelExists = $false; TunnelUp = $false; RouteOk = $false; TunnelAddrs = ''
        Heartbeat = Get-Date; Fatal = $null
    })
    Initialize-GuardCore $cfg $sync

    $workers = foreach ($block in $FastWorker, $SlowWorker) {
        $ps = [powershell]::Create()
        $ps.Runspace = [runspacefactory]::CreateRunspace()
        $ps.Runspace.Open()
        [void]$ps.AddScript($block).AddArgument($sync).AddArgument($CorePath).AddArgument($ConfigPath)
        [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke() }
    }

    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $C = @{
        Bg = [Drawing.Color]::FromArgb(24, 26, 29); Card = [Drawing.Color]::FromArgb(34, 37, 41)
        Text = [Drawing.Color]::FromArgb(222, 225, 229); Dim = [Drawing.Color]::FromArgb(140, 146, 153)
        Green = [Drawing.Color]::FromArgb(46, 213, 115); Red = [Drawing.Color]::FromArgb(255, 71, 87)
        Yellow = [Drawing.Color]::FromArgb(255, 193, 7); Gray = [Drawing.Color]::FromArgb(110, 115, 122)
        IpGreen = [Drawing.Color]::FromArgb(0, 255, 102)
    }

    function New-DotIcon($color) {
        $bmp = New-Object Drawing.Bitmap 32, 32
        $g = [Drawing.Graphics]::FromImage($bmp)
        $g.SmoothingMode = 'AntiAlias'
        $g.FillEllipse((New-Object Drawing.SolidBrush $color), 3, 3, 26, 26)
        $g.DrawEllipse((New-Object Drawing.Pen ([Drawing.Color]::FromArgb(30, 30, 30)), 2), 3, 3, 26, 26)
        $g.Dispose()
        [Drawing.Icon]::FromHandle($bmp.GetHicon())
    }
    $icons = @{ Protected = (New-DotIcon $C.Green); Blocked = (New-DotIcon $C.Red); Paused = (New-DotIcon $C.Yellow); Starting = (New-DotIcon $C.Yellow) }

    function New-Label($text, $x, $y, $w, $h, $size = 9, $style = 'Regular', $color = $null, $font = 'Segoe UI') {
        $l = New-Object Windows.Forms.Label
        $l.Text = $text; $l.Location = New-Object Drawing.Point($x, $y); $l.Size = New-Object Drawing.Size($w, $h)
        $l.Font = New-Object Drawing.Font($font, $size, [Drawing.FontStyle]$style)
        $l.ForeColor = if ($color) { $color } else { $C.Text }
        $l.BackColor = [Drawing.Color]::Transparent
        return $l
    }
    function New-Card($x, $y, $w, $h, $title) {
        $p = New-Object Windows.Forms.Panel
        $p.Location = New-Object Drawing.Point($x, $y); $p.Size = New-Object Drawing.Size($w, $h); $p.BackColor = $C.Card
        if ($title) { $p.Controls.Add((New-Label $title 12 8 ($w - 24) 20 10 'Bold' $C.Dim)) }
        return $p
    }
    function New-Button($text, $x, $y, $w) {
        $b = New-Object Windows.Forms.Button
        $b.Text = $text; $b.Location = New-Object Drawing.Point($x, $y); $b.Size = New-Object Drawing.Size($w, 32)
        $b.FlatStyle = 'Flat'; $b.FlatAppearance.BorderColor = $C.Gray
        $b.BackColor = $C.Card; $b.ForeColor = $C.Text; $b.Font = New-Object Drawing.Font('Segoe UI', 9)
        return $b
    }

    $form = New-Object Windows.Forms.Form
    $form.Text = 'IpGuard - VPN kill switch'
    $form.ClientSize = New-Object Drawing.Size(560, 787)
    $form.BackColor = $C.Bg; $form.ForeColor = $C.Text
    $form.FormBorderStyle = 'FixedSingle'; $form.MaximizeBox = $false
    $form.StartPosition = 'CenterScreen'; $form.Icon = $icons.Starting

    # --- header
    $bigDot = New-Label ([char]0x25CF) 14 0 70 80 44 'Regular' $C.Yellow
    $status = New-Label 'Starting...' 88 14 460 34 17 'Bold'
    $reason = New-Label '' 90 50 460 40 9 'Regular' $C.Dim
    $form.Controls.AddRange(@($bigDot, $status, $reason))

    # --- IP card
    $ipCard = New-Card 16 96 528 132 'YOUR PUBLIC IP'
    $ipLabel = New-Label '-' 12 32 504 40 24 'Bold' $C.IpGreen 'Consolas'
    $ipLabel.TextAlign = 'MiddleCenter'
    $countryLabel = New-Label '' 12 74 504 26 13 'Regular'
    $countryLabel.TextAlign = 'MiddleCenter'
    $ispLabel = New-Label '' 12 100 504 22 9 'Regular' $C.Dim
    $ispLabel.TextAlign = 'MiddleCenter'
    $ipCard.Controls.AddRange(@($ipLabel, $countryLabel, $ispLabel))
    $form.Controls.Add($ipCard)

    # --- checks card
    $checkCard = New-Card 16 238 528 257 'CHECKS'
    $rows = @{}
    $rowDefs = @(
        @('Tunnel', 'VPN tunnel'), @('Route', 'Traffic routing'), @('IpOk', 'Allowed IP'), @('Country', 'Country'),
        @('V6', 'IPv6 leak'), @('Dns', 'DNS leak'), @('Proxy', 'System proxy'), @('Fw', 'Kill switch')
    )
    $y = 34
    foreach ($d in $rowDefs) {
        $dot = New-Label ([char]0x25CF) 12 ($y - 4) 24 26 13 'Regular' $C.Gray
        $name = New-Label $d[1] 38 $y 120 22 10 'Bold'
        $detail = New-Label '' 160 $y 360 22 9.5 'Regular' $C.Dim
        $checkCard.Controls.AddRange(@($dot, $name, $detail))
        $rows[$d[0]] = @{ Dot = $dot; Detail = $detail }
        $y += 27
    }
    $form.Controls.Add($checkCard)

    # --- DNS servers card
    $dnsCard = New-Card 16 505 528 104 'DNS SERVERS SEEN (leak test)'
    $dnsList = New-Object Windows.Forms.ListBox
    $dnsList.Location = New-Object Drawing.Point(12, 30); $dnsList.Size = New-Object Drawing.Size(504, 68)
    $dnsList.BackColor = $C.Card; $dnsList.ForeColor = $C.Text; $dnsList.BorderStyle = 'None'
    $dnsList.Font = New-Object Drawing.Font('Consolas', 9)
    $dnsCard.Controls.Add($dnsList)
    $form.Controls.Add($dnsCard)

    # --- log card
    $logCard = New-Card 16 619 528 112 'EVENTS'
    $logList = New-Object Windows.Forms.ListBox
    $logList.Location = New-Object Drawing.Point(12, 30); $logList.Size = New-Object Drawing.Size(504, 78)
    $logList.BackColor = $C.Card; $logList.ForeColor = $C.Text; $logList.BorderStyle = 'None'
    $logList.Font = New-Object Drawing.Font('Consolas', 8.5); $logList.HorizontalScrollbar = $true
    $logCard.Controls.Add($logList)
    $form.Controls.Add($logCard)

    # --- buttons
    $btnRecheck = New-Button 'Re-check now' 16 743 124
    $btnPause   = New-Button 'Pause protection' 150 743 140
    $btnLog     = New-Button 'Open log' 300 743 110
    $btnExit    = New-Button 'Exit' 420 743 124
    $form.Controls.AddRange(@($btnRecheck, $btnPause, $btnLog, $btnExit))

    # --- tray
    $tray = New-Object Windows.Forms.NotifyIcon
    $tray.Icon = $icons.Starting; $tray.Text = 'IpGuard - starting'; $tray.Visible = $true
    $menu = New-Object Windows.Forms.ContextMenuStrip
    $miOpen = $menu.Items.Add('Open IpGuard')
    $miRecheck = $menu.Items.Add('Re-check now')
    $miPause = $menu.Items.Add('Pause protection')
    [void]$menu.Items.Add((New-Object Windows.Forms.ToolStripSeparator))
    $miExit = $menu.Items.Add('Exit (restore normal internet)')
    $tray.ContextMenuStrip = $menu

    $script:Exiting = $false
    $script:LastState = $null
    $script:LastLogSeq = -1
    $script:LastDnsCheck = $null

    $showForm = {
        $form.Show(); $form.ShowInTaskbar = $true; $form.WindowState = 'Normal'; $form.Activate()
    }
    $togglePause = {
        if ($sync.Paused) { $sync.Command = 'Resume'; return }
        $r = [Windows.Forms.MessageBox]::Show('Pause protection? Your internet will work normally WITHOUT the kill switch until you resume.',
            'IpGuard', 'YesNo', 'Warning')
        if ($r -eq 'Yes') { $sync.Command = 'Pause' }
    }
    $exitGuard = {
        $r = [Windows.Forms.MessageBox]::Show('Exit IpGuard? The kill switch will be turned off and normal internet restored.',
            'IpGuard', 'YesNo', 'Warning')
        if ($r -ne 'Yes') { return }
        $script:Exiting = $true
        $sync.RestoreOnExit = $true; $sync.Stop = $true
        $status.Text = 'Stopping...'
        $deadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $deadline -and -not $workers[0].Handle.IsCompleted) {
            [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 100
        }
        $tray.Visible = $false
        $form.Close()
    }

    $btnRecheck.Add_Click({ $sync.Command = 'Recheck' })
    $miRecheck.Add_Click({ $sync.Command = 'Recheck' })
    $btnPause.Add_Click($togglePause)
    $miPause.Add_Click($togglePause)
    $btnLog.Add_Click({ if ($script:LogPath -and (Test-Path $script:LogPath)) { Start-Process notepad.exe $script:LogPath } })
    $btnExit.Add_Click($exitGuard)
    $miExit.Add_Click($exitGuard)
    $miOpen.Add_Click($showForm)
    $tray.Add_DoubleClick($showForm)

    $form.Add_Resize({ if ($form.WindowState -eq 'Minimized') { $form.Hide(); $form.ShowInTaskbar = $false } })
    $form.Add_FormClosing({
        param($s, $e)
        if ($e.CloseReason -eq 'WindowsShutDown') { $sync.RestoreOnExit = $false; $sync.Stop = $true; $tray.Visible = $false; return }
        if (-not $script:Exiting) { $e.Cancel = $true; $form.Hide(); $form.ShowInTaskbar = $false }
    })
    $form.Add_Shown({ if ($Minimized) { $form.Hide(); $form.ShowInTaskbar = $false } })

    function Set-Row($key, $state, $text) {
        $color = switch ($state) { 'ok' { $C.Green } 'bad' { $C.Red } 'warn' { $C.Yellow } default { $C.Gray } }
        $rows[$key].Dot.ForeColor = $color
        $rows[$key].Detail.Text = $text
    }

    $timer = New-Object Windows.Forms.Timer
    $timer.Interval = 300
    $timer.Add_Tick({
        $state = $sync.State
        if (-not $sync.Fatal -and $workers[0].Handle.IsCompleted -and -not $script:Exiting) {
            $why = @($workers[0].PS.Streams.Error) | Select-Object -Last 1
            if (-not $why) { $why = $workers[0].PS.InvocationStateInfo.Reason }
            $sync.Fatal = "checker stopped unexpectedly: $why"
        }
        if ($sync.Fatal) { $state = 'Blocked' }
        $stale = ((Get-Date) - $sync.Heartbeat).TotalSeconds -gt 8 -and $state -ne 'Starting'

        # header
        switch ($state) {
            'Protected' { $bigDot.ForeColor = $C.Green;  $status.Text = 'PROTECTED - Internet ON' }
            'Blocked'   { $bigDot.ForeColor = $C.Red;    $status.Text = 'BLOCKED - Internet OFF' }
            'Paused'    { $bigDot.ForeColor = $C.Yellow; $status.Text = 'PAUSED - NOT protected' }
            default     { $bigDot.ForeColor = $C.Yellow; $status.Text = 'Starting...' }
        }
        $reason.Text = if ($sync.Fatal) { "Guard error: $($sync.Fatal)" }
                       elseif ($stale) { 'Guard is not responding (checks stalled)' }
                       elseif ($sync.Problems.Count) { ($sync.Problems -join "`n") }
                       elseif ($state -eq 'Protected') { 'Connection verified: correct IP, allowed country, no leaks found.' }
                       else { '' }

        # IP card
        $geo = $sync.Geo
        $ipOk = $sync.PublicIp -and (Test-IpAllowed $sync.PublicIp $cfg)
        $countryOk = $geo -and (Test-CountryAllowed $geo.Country $cfg)
        $ipLabel.Text = if ($sync.PublicIp) { $sync.PublicIp } else { 'unknown' }
        $ipLabel.ForeColor = if ($ipOk -and $countryOk) { $C.IpGreen } elseif ($sync.PublicIp) { $C.Red } else { $C.Gray }
        if ($geo) {
            $dot = [char]0x25CF
            $countryLabel.Text = "$dot  $($geo.CountryName) ($($geo.Country))"
            $countryLabel.ForeColor = if ($countryOk) { $C.Green } else { $C.Red }
            $ispLabel.Text = (@($geo.City, $geo.Isp) | Where-Object { $_ }) -join '  -  '
        } else {
            $countryLabel.Text = ''; $ispLabel.Text = ''
        }

        # checks
        if (-not $sync.TunnelExists) { Set-Row 'Tunnel' 'bad' "'$($cfg.TunnelInterface)' not found" }
        elseif ($sync.TunnelUp)      { Set-Row 'Tunnel' 'ok' "$($cfg.TunnelInterface) is up ($($sync.TunnelAddrs)), DNS $($sync.TunnelDns)" }
        else                         { Set-Row 'Tunnel' 'bad' "$($cfg.TunnelInterface) is down" }
        if ($sync.RouteOk) { Set-Row 'Route' 'ok' 'All traffic goes through the tunnel' } else { Set-Row 'Route' 'bad' 'Default route is NOT the tunnel' }

        $allowedText = (@($cfg.AllowedIPs) -join ', ')
        if (-not $sync.PublicIp) { Set-Row 'IpOk' 'unknown' "waiting... (allowed: $allowedText)" }
        elseif ($ipOk)           { Set-Row 'IpOk' 'ok' "$($sync.PublicIp) is allowed" }
        else                     { Set-Row 'IpOk' 'bad' "$($sync.PublicIp) is NOT in: $allowedText" }

        $allowedCountries = (@($cfg.AllowedCountries) -join ', ')
        if (-not $geo)      { Set-Row 'Country' 'unknown' "unknown (allowed: $allowedCountries)" }
        elseif ($countryOk) { Set-Row 'Country' 'ok' "$($geo.CountryName) - allowed" }
        else                { Set-Row 'Country' 'bad' "$($geo.CountryName) - NOT allowed ($allowedCountries)" }

        if (-not $sync.LastV6Check) { Set-Row 'V6' 'unknown' 'testing...' }
        elseif (-not $sync.PublicIPv6) { Set-Row 'V6' 'ok' 'IPv6 not reachable - no leak' }
        elseif ($sync.Ipv6Leak) { Set-Row 'V6' 'bad' "LEAK: $($sync.PublicIPv6)" }
        else { Set-Row 'V6' 'ok' "$($sync.PublicIPv6) ($($sync.Ipv6Geo.CountryName))" }

        if (-not $sync.LastDnsCheck) { Set-Row 'Dns' 'unknown' $(if ($sync.DnsTesting) { 'testing...' } else { 'waiting for first test' }) }
        elseif ($sync.DnsLeak) { Set-Row 'Dns' 'bad' "LEAK: $($sync.DnsLeakText)" }
        else { Set-Row 'Dns' 'ok' ("$(@($sync.DnsServers).Count) server(s), all in allowed countries - tested $($sync.LastDnsCheck.ToString('HH:mm:ss'))" + $(if ($sync.DnsTesting) { ' (testing...)' } else { '' })) }

        $proxy = Get-SystemProxy
        if (-not $sync.ProxyManaged) { Set-Row 'Proxy' $(if ($proxy.On) { 'warn' } else { 'unknown' }) $(if ($proxy.On) { "ON ($($proxy.Text)) - not managed now" } else { 'off - not managed now' }) }
        elseif ($proxy.On) { Set-Row 'Proxy' 'bad' "ON ($($proxy.Text)) - turning off..." }
        elseif ($sync.LastProxyOff -and ((Get-Date) - $sync.LastProxyOff).TotalSeconds -lt 15) { Set-Row 'Proxy' 'warn' "v2rayN turned it on - switched off at $($sync.LastProxyOff.ToString('HH:mm:ss'))" }
        else { Set-Row 'Proxy' 'ok' 'Off - apps cannot go around the kill switch' }

        $pausedText = if ($sync.PausedRules) { "; $($sync.PausedRules) other allow rules paused" } else { '' }
        if ($sync.Paused)     { Set-Row 'Fw' 'warn' 'PAUSED - firewall restored to normal' }
        elseif (-not $sync.Armed) { Set-Row 'Fw' 'unknown' 'arming...' }
        elseif ($sync.Blocked) { Set-Row 'Fw' 'bad' "Armed - all internet BLOCKED$pausedText" }
        else                  { Set-Row 'Fw' 'ok' "Armed - tunnel only$pausedText" }

        # DNS servers list
        if ($sync.LastDnsCheck -and $sync.LastDnsCheck -ne $script:LastDnsCheck) {
            $script:LastDnsCheck = $sync.LastDnsCheck
            $dnsList.Items.Clear()
            foreach ($s in @($sync.DnsServers)) {
                $mark = if (Test-CountryAllowed $s.Country $cfg) { 'OK  ' } else { 'LEAK' }
                [void]$dnsList.Items.Add(('{0} {1,-16} {2,-12} {3}' -f $mark, $s.Ip, $s.CountryName, $s.Org))
            }
        }

        # log
        if ($sync.LogSeq -ne $script:LastLogSeq) {
            $script:LastLogSeq = $sync.LogSeq
            $lines = @($sync.Log.ToArray())
            $logList.BeginUpdate(); $logList.Items.Clear()
            for ($i = $lines.Count - 1; $i -ge [Math]::Max(0, $lines.Count - 100); $i--) { [void]$logList.Items.Add($lines[$i]) }
            $logList.EndUpdate()
        }

        # buttons / tray
        $btnPause.Text = if ($sync.Paused) { 'Resume protection' } else { 'Pause protection' }
        $miPause.Text = $btnPause.Text
        if ($state -ne $script:LastState) {
            $ico = $icons[$state]; if (-not $ico) { $ico = $icons.Starting }
            $tray.Icon = $ico; $form.Icon = $ico
            $ipShort = if ($sync.PublicIp) { $sync.PublicIp } else { '?' }
            $tip = "IpGuard: $state - $ipShort"
            $tray.Text = $tip.Substring(0, [Math]::Min(63, $tip.Length))
            if ($script:LastState -and -not $form.Visible -and $state -in 'Protected', 'Blocked') {
                $msg = if ($state -eq 'Blocked') { ($sync.Problems -join '; ') } else { "Connected via $ipShort ($($geo.CountryName))" }
                if (-not $msg) { $msg = $state }
                $tray.ShowBalloonTip(4000, "IpGuard: $(if ($state -eq 'Blocked') { 'internet BLOCKED' } else { 'internet ON' })", $msg,
                    $(if ($state -eq 'Blocked') { 'Warning' } else { 'Info' }))
            }
            $script:LastState = $state
        }
    })
    $timer.Start()

    [Windows.Forms.Application]::Run($form)

    $timer.Stop(); $tray.Visible = $false; $tray.Dispose()
    $sync.Stop = $true
    $mutex.ReleaseMutex()
}

# ====================================================================== modes

switch ($Mode) {

    'Gui' {
        try { Start-GuardGui }
        catch {
            # The window runs without a console, so show startup errors instead of exiting silently
            Add-Type -AssemblyName System.Windows.Forms
            [void][System.Windows.Forms.MessageBox]::Show("IpGuard could not start:`n`n$($_.Exception.Message)", 'IpGuard', 'OK', 'Error')
        }
    }

    'Check' {
        $cfg = Read-GuardConfig $ConfigPath
        function Show-Result($name, $ok, $text) {
            $tag = if ($ok -eq $true) { '[ OK ]' } elseif ($ok -eq $false) { '[FAIL]' } else { '[ ?? ]' }
            $color = if ($ok -eq $true) { 'Green' } elseif ($ok -eq $false) { 'Red' } else { 'Yellow' }
            Write-Host ('{0} {1,-16} {2}' -f $tag, $name, $text) -ForegroundColor $color
        }
        $tun = Get-TunnelInfo $cfg.TunnelInterface
        Show-Result 'VPN tunnel' $tun.Up "$($cfg.TunnelInterface) exists=$($tun.Exists) up=$($tun.Up) addr=$($tun.Addresses -join ',')"
        Show-Result 'Routing' (Test-RouteViaTunnel $tun) 'default route goes through the tunnel'
        $tunDns = @((Get-DnsClientServerAddress -InterfaceIndex $tun.Index -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
        $dnsAnswers = $false
        if ($tunDns.Count) { try { [void](Resolve-DnsName example.com -Server $tunDns[0] -DnsOnly -QuickTimeout -Type A -ErrorAction Stop); $dnsAnswers = $true } catch { } }
        Show-Result 'Tunnel DNS' $dnsAnswers "$($tunDns -join ', ') $(if ($dnsAnswers) { 'answers' } else { 'does NOT answer - Windows falls back to the Wi-Fi/ISP DNS' })"
        $ip = $null
        foreach ($u in $cfg.IpServices) { $ip = ConvertTo-IpString (Invoke-GuardHttp $u); if ($ip) { break } }
        Show-Result 'Public IP' $(if ($ip) { Test-IpAllowed $ip $cfg } else { $null }) "$ip  (allowed: $($cfg.AllowedIPs -join ', '))"
        $geo = Get-IpGeo $ip
        Show-Result 'Country' $(if ($geo) { Test-CountryAllowed $geo.Country $cfg } else { $null }) "$($geo.CountryName) ($($geo.Country)) $($geo.City) - $($geo.Isp)"
        $proxy = Get-SystemProxy
        Show-Result 'System proxy' (-not $proxy.On) $(if ($proxy.On) { "ON ($($proxy.Text)) - apps using it bypass the kill switch" } else { 'off' })
        $v6 = Get-PublicIPv6
        if ($v6) { $g6 = Get-IpGeo $v6; Show-Result 'IPv6' ($g6 -and (Test-CountryAllowed $g6.Country $cfg)) "$v6 ($($g6.CountryName))" }
        else { Show-Result 'IPv6' $true 'not reachable - no IPv6 leak' }
        Write-Host 'Running DNS leak test...' -ForegroundColor Gray
        $dns = Invoke-DnsLeakTest
        if (-not $dns -or $dns.Count -eq 0) { Show-Result 'DNS leak' $null 'test failed' }
        else {
            foreach ($s in $dns) { Show-Result 'DNS server' (Test-CountryAllowed $s.Country $cfg) "$($s.Ip)  $($s.CountryName)  $($s.Org)" }
        }
    }

    'AddCurrentIP' {
        $cfg = Read-GuardConfig $ConfigPath
        $ip = $null
        foreach ($u in $cfg.IpServices) { $ip = ConvertTo-IpString (Invoke-GuardHttp $u); if ($ip) { break } }
        if (-not $ip) { throw 'Could not determine public IP' }
        $raw = Get-Content $ConfigPath -Raw | ConvertFrom-Json
        if (@($raw.AllowedIPs) -contains $ip) { Write-Host "$ip is already allowed"; break }
        $raw.AllowedIPs = @(@($raw.AllowedIPs | Where-Object { $_ -and $_ -ne 'PUT.YOUR.VPN.IP' }) + $ip)
        $raw | ConvertTo-Json -Depth 5 | Set-Content $ConfigPath -Encoding UTF8
        Write-Host "Added $ip to AllowedIPs (restart IpGuard to apply)" -ForegroundColor Green
    }

    'Status' {
        Write-Host "Kill switch armed : $(Test-KillSwitchArmed)"
        Get-NetFirewallRule -Group 'IpGuard' -ErrorAction SilentlyContinue |
            Select-Object Name, DisplayName, Enabled | Format-Table -AutoSize | Out-Host
        Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultOutboundAction | Format-Table -AutoSize | Out-Host
        $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Write-Host "Autostart task    : $(if ($task) { $task.State } else { 'not installed' })"
    }

    'Unblock' {
        Stop-OtherGuards
        Restore-Firewall
        Write-Host 'IpGuard stopped and normal internet restored.' -ForegroundColor Green
    }

    'Install' {
        $arg = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`" -Minimized -ConfigPath `"$ConfigPath`""
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg -WorkingDirectory $PSScriptRoot
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
        $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -RunLevel Highest -LogonType Interactive
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
        Start-ScheduledTask -TaskName $TaskName
        Write-Host "Installed: IpGuard now starts minimized (tray) at every logon, and was started now." -ForegroundColor Green
    }

    'Uninstall' {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Stop-OtherGuards
        Restore-Firewall
        Write-Host 'Autostart removed, IpGuard stopped, normal internet restored.' -ForegroundColor Green
    }
}

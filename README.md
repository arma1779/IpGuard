# IpGuard

A whole-system VPN kill switch for Windows, built on Windows Firewall, with a small status window and tray icon.

Internet is allowed **only** while all of these are true:

- the VPN tunnel interface (e.g. `xray_tun`) is up and the default route goes through it
- your public IP is one of the IPs you allow
- that IP is in a country you allow
- no IPv6 leak and no DNS leak is found

If any check fails, all traffic is blocked within about a second, including apps that are already connected (Chrome and so on).
Made for **v2rayN / Xray in TUN mode**, but it works with any VPN that creates a tunnel network adapter.

## Requirements

- Windows 10 or 11, Windows PowerShell 5.1 (built in)
- Administrator rights (it changes Windows Firewall; you get a UAC prompt)
- A VPN client running in **TUN mode** (system-proxy-only mode is not enough; see [How it works](#how-it-works))

## Quick start

1. Download or clone this folder.
2. Copy `config.example.json` to `config.json` and edit it:
   - `AllowedIPs`: your VPN's public IP (or connect the VPN and run `Start-IpGuard.bat AddCurrentIP`)
   - `AllowedCountries`: e.g. `["DE"]`
   - `TunnelInterface`: your tunnel adapter's name (`Get-NetAdapter` lists them; v2rayN with Xray uses `xray_tun`)
   - `VpnApps`: full paths to your VPN programs, which must be able to reach the VPN server
3. Connect your VPN.
4. Double-click **`Start-IpGuard.bat`** and accept the admin prompt.

The window turns green within a few seconds once your connection is verified.
Closing or minimizing it sends it to the tray. Protection keeps running until you click **Exit**.

## Commands

| Command | What it does |
|---|---|
| `Start-IpGuard.bat` | Open the guard window (admin). Running it again replaces a running copy. |
| `Start-IpGuard.bat Check` | Read-only test: tunnel, routing, tunnel DNS, IP, country, system proxy, IPv6, DNS leak. No admin needed. |
| `Start-IpGuard.bat AddCurrentIP` | Add your current public IP to `AllowedIPs`. |
| `Start-IpGuard.bat Status` | Show the firewall state and whether autostart is installed. |
| `Start-IpGuard.bat Install` | Start IpGuard minimized at every logon (scheduled task). |
| `Start-IpGuard.bat Uninstall` | Remove autostart, stop the guard, restore normal internet. |
| `Start-IpGuard.bat Unblock` | **Emergency**: stop the guard and restore normal internet. |

## Configuration

| Key | Default | Meaning |
|---|---|---|
| `AllowedIPs` | `[]` | Allowed public IPs. Wildcards work (`185.10.*`). Empty = any IP. |
| `AllowedCountries` | `[]` | ISO country codes (`DE`, `NL`...). Empty = any country. |
| `TunnelInterface` | `xray_tun` | Name of the VPN's tunnel adapter. |
| `VpnApps` | `[]` | VPN programs allowed to use the real network (to reach the VPN server). |
| `TunnelDnsServers` | `1.1.1.1, 8.8.8.8` | DNS set on the tunnel adapter while armed. `[]` = don't touch. |
| `ManageSystemProxy` | `true` | Keep the Windows system proxy off while armed. |
| `AllowLan` | `false` | Allow the local network (printers, router page). Can leak DNS to your router. |
| `AllowSystemDnsOutsideTunnel` | `false` | Allow Windows DNS outside the tunnel. Leaks DNS; only for VPN clients that need it. |
| `FastCheckMs` | `250` | How often the tunnel and routing are checked. |
| `PublicIpCheckMs` | `1000` | How often the public IP is checked. |
| `FailuresBeforeBlock` | `2` | Failed IP checks in a row before blocking. |
| `GoodChecksBeforeUnblock` | `2` | Good IP checks in a row before unblocking. |
| `LeakCheckSeconds` | `30` | IPv6 leak test interval. |
| `DnsLeakCheckSeconds` | `120` | DNS leak test interval. |
| `DnsLeakAction` | `Block` | `Block` or `Warn` when a DNS server is outside the allowed countries. |
| `KillConnectionsOnBlock` | `true` | Drop already-open connections when blocking. |
| `IpServices` | see example | Services used to read your public IP; they rotate each check. |
| `LogFile` | `ipguard.log` | Event log, next to the scripts. |

## How it works

While IpGuard runs, Windows Firewall's default outbound action is **Block** on every profile. Only these can use the network:

- your **VPN apps** (any interface, so they can reach the VPN server)
- **DHCP**
- traffic whose source is the **tunnel's address**. This rule is switched on only while every check passes.
- IpGuard itself and Windows DNS, **through the tunnel only**, so it can keep checking while blocked

So a dropped tunnel cannot leak: no other app can use the real network adapter even for a moment.

Things it also takes care of, found while testing with v2rayN:

- **Other firewall allow rules are paused.** Windows ships about 160 enabled outbound allow rules, for example *Core Networking - DNS (UDP-Out)* and Store apps. Each one would be a hole in a "block everything" policy, so they are paused while armed and switched back on when you exit.
- **The system proxy is kept off.** v2rayN can set the Windows system proxy (`127.0.0.1:10808`). Apps using it reach the VPN client over loopback, which Windows Firewall cannot filter, so they would go around the kill switch. TUN already carries all traffic, so IpGuard turns the proxy off while armed. Set v2rayN to *Clear system proxy* so the two don't fight.
- **The tunnel DNS is fixed.** v2rayN can give the tunnel its own address (`172.18.0.1`) as DNS server. Nothing answers there, so Windows silently falls back to the Wi-Fi/ISP DNS. IpGuard sets the tunnel DNS to `TunnelDnsServers` each time the tunnel comes up.

Checks:

| Check | How | How often |
|---|---|---|
| Tunnel up, routing through it | local adapter and route table | every 250 ms |
| Public IP | HTTPS to `IpServices`, never through a proxy, new connection each time | every 1 s |
| Country | ipwho.is, then ipinfo.io, then country.is (cached per IP) | when the IP changes |
| IPv6 leak | `api6.ipify.org` must be unreachable, or in an allowed country | every 30 s |
| DNS leak | [bash.ws](https://bash.ws) test, the same method as ipleak.net / dnsleaktest | every 2 min |

The DNS and IPv6 tests run in a separate background thread, so slow tests never delay the fast checks.

## Recovery

- **Exit** (window or tray menu) restores the firewall exactly as it was and switches the paused rules back on.
- If IpGuard is killed or the PC shuts down while armed, the block **stays in place** (fail-closed). Start IpGuard again, or run `Start-IpGuard.bat Unblock`.
- The original firewall settings and the list of paused rules are kept in `ipguard.state.json` until they are restored.

## Limitations

- Apps that you manually set to use the VPN's local proxy (for example Telegram set to `socks5 127.0.0.1:10808`) talk to the VPN client over loopback, which the firewall cannot see. Remove those settings; TUN already covers them.
- Already-open IPv6 TCP connections are not dropped on block (IPv4 only). New ones are blocked by the firewall.
- WSL / Hyper-V VMs use the host's NAT and are not filtered by these rules.
- Another program that changes Windows Firewall while IpGuard is armed can undo its rules.
- IpGuard contacts third-party services for its checks: Cloudflare (`1.1.1.1`), ipify, Amazon checkip, icanhazip, ipwho.is, ipinfo.io, country.is and bash.ws.

## Testing without admin

`tests/Test-Workers.ps1` runs the real background checkers for a few seconds with every firewall, proxy and DNS change replaced by a stub, and prints what they decided:

```powershell
powershell -ExecutionPolicy Bypass -File .\tests\Test-Workers.ps1
```

Your VPN should be connected, and `config.json` must exist.

## Files

| File | Purpose |
|---|---|
| `IpGuard.ps1` | Entry point: modes, background checkers, status window |
| `IpGuard.Core.ps1` | Shared functions: checks, firewall, proxy, DNS |
| `Start-IpGuard.bat` | Double-click launcher |
| `config.example.json` | Template for your `config.json` (which is git-ignored) |
| `tests/Test-Workers.ps1` | No-admin test of the checkers |

## License

[MIT](LICENSE)

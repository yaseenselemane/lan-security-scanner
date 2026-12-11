# lan-security-scanner

[![tests](https://github.com/yaseenselemane/lan-security-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/yaseenselemane/lan-security-scanner/actions/workflows/tests.yml)

A small Python tool that looks at the network your laptop is on and answers three questions:

1. **What is on my network?** Every live device with its IP, MAC address, maker and hostname.
2. **Is anything exposing a risky service?** Telnet, FTP, SMB, RDP, VNC, UPnP and web admin pages, each rated by severity with a plain-English reason.
3. **Has anything new joined since last time?** Known devices are kept in a local baseline, so unfamiliar devices stand out.

After every scan it opens an HTML dashboard in your browser, and also saves a Markdown report and a JSON export. Standard library only, no Npcap or admin rights needed.

![Dashboard with sample data](docs/dashboard.png)

*Dashboard with made-up sample data.*

## How it works

| Step | Method | Why this way |
|---|---|---|
| Find the subnet | Ask the OS which interface holds the default route, then read its mask from `ipconfig` | Detected every run, never hardcoded. Refuses public ranges and anything bigger than a /22 |
| Find live hosts | Ping every address (32 at a time), then read the Windows ARP table with `arp -a` | Devices that block ping still have to answer ARP, so they show up in the table anyway. No raw packets needed |
| Identify makers | Look up the first 3 bytes of the MAC in `data/oui.csv` (about 9,400 prefixes from the IEEE registry) | Works offline. No network calls at scan time |
| Check ports | Plain TCP connect to each risky port, read up to 512 bytes of banner | Non-intrusive: no exploits, no logins, no service fingerprinting |
| Check UPnP | One SSDP discovery message to `239.255.255.250:1900` (UDP) | UPnP lives on UDP, so a TCP check on 1900 would miss it |
| Spot new devices | Compare MACs against `baseline.json` | New devices are flagged and **not** trusted automatically: you confirm them with `--accept` |

## Why each port is flagged

| Port | Service | Severity | Why it matters |
|---|---|---|---|
| 23 | Telnet | HIGH | Unencrypted remote login. IoT botnets like Mirai scan the internet for Telnet and try factory passwords |
| 3389 | RDP | HIGH | Remote Desktop gives full control of a PC and is one of the most password-guessed services there is |
| 5900 | VNC | HIGH | Remote screen sharing that often has a weak or empty password and may not be encrypted |
| 21 | FTP | MEDIUM | Sends usernames, passwords and files in plain text. Often left on with anonymous login |
| 445 | SMB | MEDIUM | Windows file sharing. WannaCry and other worms spread over SMB, so it should only be open where you share files |
| 1900 | UPnP (on the router) | MEDIUM | Lets any device on the LAN open ports on the router to the internet, without asking you |
| 1900 | UPnP (other devices) | LOW | Normal for smart TVs and casting, but it is one more service listening on the network |
| 80 / 8080 | HTTP | MEDIUM | A web page over plain HTTP. If it is an admin login, the password crosses the network unencrypted |
| 443 | HTTPS | INFO | Encrypted admin page. Fine, as long as the default password was changed |
| - | New device | MEDIUM | Not in the baseline. Make sure you recognise it |

**"Random/virtual MAC"** means the MAC has the *locally administered* bit set. Phones and laptops use a random MAC per Wi-Fi network for privacy, and routers and mesh nodes use them for virtual interfaces, so there is no maker to look up. The baseline still tracks them.

## Example report

Sample data only (made-up addresses), not from a real network:

```
# LAN security scan: 192.168.50.0/24

Scanned 2026-01-15T19:42:10 from 192.168.50.23. 6 devices found. 2 high, 3 medium, 1 low findings.
```

| Severity | Device | Port | Issue | Why it matters |
|---|---|---|---|---|
| HIGH | 192.168.50.31 (Hangzhou Hikvision Digital Technology Co.Ltd.) | 23/Telnet | Telnet | Telnet is an unencrypted remote login; botnets like Mirai scan for it and try default passwords. |
| HIGH | 192.168.50.60 (DESKTOP-SAMPLE) | 3389/RDP | RDP | Remote Desktop gives full control of the machine and is a top target for password-guessing attacks. |
| MEDIUM | 192.168.50.77 (Random/virtual MAC) | - | New device | This device is not in your baseline. Make sure you recognise it, then run with --accept. |
| MEDIUM | 192.168.50.1 (TP-Link Corporation Limited) | 80/HTTP | HTTP/1.0 200 OK | A web page over plain HTTP; if it is an admin login, the password crosses the network unencrypted. |
| MEDIUM | 192.168.50.1 (TP-Link Corporation Limited) | 1900/UPnP | Linux UPnP/1.0 | UPnP on the router lets any device on the LAN open ports to the internet without asking you. |
| LOW | 192.168.50.45 (Random/virtual MAC) | 1900/UPnP | Linux UPnP/1.0 Chromecast | Announces itself to every device on the LAN (normal for TVs and casting); one more service listening. |

| IP | MAC | Maker | Hostname | Open ports | Status |
|---|---|---|---|---|---|
| 192.168.50.1 | 00:5F:67:AA:10:01 | TP-Link Corporation Limited | - | 80, 1900 | known (router) |
| 192.168.50.31 | 24:0F:9B:AA:10:31 | Hangzhou Hikvision Digital Technology Co.Ltd. | - | 23, 80 | known |
| 192.168.50.40 | B8:27:EB:AA:10:40 | Raspberry Pi Foundation | pi | none | known |
| 192.168.50.45 | 7A:00:00:AA:10:45 | Random/virtual MAC | - | 1900 | known |
| 192.168.50.60 | F0:D5:BF:AA:10:60 | Intel Corporate | DESKTOP-SAMPLE | 3389 | known |
| 192.168.50.77 | DA:00:00:AA:10:77 | Random/virtual MAC | - | none | NEW |

The JSON export (`reports/scan-<time>.json`) has the same data for scripts or dashboards.

## Run it

Needs Windows and Python 3.10+. Nothing to install.

```powershell
git clone https://github.com/yaseenselemane/lan-security-scanner
cd lan-security-scanner
python lan_scanner.py
```

Or just double-click **`Scan.bat`**. A /24 scan takes about 15 seconds, then the dashboard opens in your browser.

- The first run saves every device to `baseline.json`.
- Later runs flag anything not in the baseline as **NEW**.
- Once you recognise a new device, run `python lan_scanner.py --accept` to add it.
- Reports go to `reports/` (change with `--out`). Add `--no-browser` to skip opening the dashboard.

`baseline.json` and `reports/` are gitignored because they hold real MACs and IPs from your network.

Run the tests:

```powershell
python -m unittest -v
```

The subnet maths, `ipconfig` and `arp -a` parsing, OUI lookup, severity rules, baseline diff and report rendering are all pure functions, tested against made-up sample output.

## Limits

- Windows only, because discovery reads `ipconfig` and `arp -a` (English output).
- The scanning laptop itself is not listed.
- A device that blocks ping and has not talked recently can be missed. One that just left can still show for a minute while its ARP entry ages out.
- Devices with random MACs get a new MAC if they forget the network, so they show up as NEW again.
- `data/oui.csv` holds only common home and small-office brands. Rebuild it with `tools/build_oui.py` from the full IEEE list.

## Ethics

Only scan networks you own or have permission to scan. The tool refuses public IP ranges and only scans the subnet the laptop is connected to, but permission is still on you.

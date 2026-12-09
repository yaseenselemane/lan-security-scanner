"""lan-security-scanner: find devices on your own LAN and flag risky open ports.

Non-intrusive by design: ping + ARP table for discovery, plain TCP connects for ports,
one short banner read, one SSDP query for UPnP. No exploits, no logins, no brute force.
Windows only for discovery (reads `ipconfig` and `arp -a`).
"""
import argparse
import html
import ipaddress
import json
import re
import socket
import subprocess
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUI_FILE = HERE / "data" / "oui.csv"
WORKERS = 32  # keeps RAM and process count low on small laptops
MIN_PREFIX = 22  # refuse anything bigger than a /22 (1022 hosts)

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

# port -> (service, severity, why it matters)
PORT_RULES = {
    21: ("FTP", "MEDIUM", "FTP sends usernames, passwords and files in plain text, and is often left open with anonymous login."),
    23: ("Telnet", "HIGH", "Telnet is an unencrypted remote login; botnets like Mirai scan for it and try default passwords."),
    445: ("SMB", "MEDIUM", "Windows file sharing; worms like WannaCry spread over SMB, so it should only be open where you share files."),
    3389: ("RDP", "HIGH", "Remote Desktop gives full control of the machine and is a top target for password-guessing attacks."),
    5900: ("VNC", "HIGH", "VNC remote screen access often has a weak or no password and may not be encrypted."),
    1900: ("UPnP", "MEDIUM", "UPnP on the router lets any device on the LAN open ports to the internet without asking you."),
    80: ("HTTP", "MEDIUM", "A web page over plain HTTP; if it is an admin login, the password crosses the network unencrypted."),
    8080: ("HTTP-alt", "MEDIUM", "A second web server, often a device admin panel, over plain HTTP; check it is meant to be there."),
    443: ("HTTPS", "INFO", "Encrypted web admin page; fine, as long as the default password has been changed."),
}
TCP_PORTS = [21, 23, 80, 443, 445, 3389, 5900, 8080]  # 1900 is checked with SSDP (UDP), see ssdp_responders
UPNP_DEVICE_RULE = ("UPnP", "LOW", "Announces itself to every device on the LAN (normal for TVs and casting); one more service listening.")
NEW_DEVICE_WHY = "This device is not in your baseline. Make sure you recognise it, then run with --accept."


# ---------- pure functions (unit tested) ----------

def adapter_info(ipconfig_text, ip):
    """(subnet mask, IPv4 default gateway) that `ipconfig` lists for the adapter holding ip."""
    for block in re.split(r"\n(?=\S)", ipconfig_text):  # one block per adapter
        if not re.search(rf"IPv4 Address[ .]*:\s*{re.escape(ip)}(?!\d)", block):
            continue
        mask = re.search(r"Subnet Mask[ .]*:\s*([\d.]+)", block)
        # the gateway may be an IPv6 line followed by an indented IPv4 line
        gw = re.search(r"Default Gateway[ .]*:((?:[ \t]*[0-9A-Fa-f:.%]*\r?\n)+)", block + "\n")
        gw_ip = re.search(r"\d+\.\d+\.\d+\.\d+", gw.group(1)) if gw else None
        return (mask.group(1) if mask else None), (gw_ip.group(0) if gw_ip else None)
    return None, None


def local_network(ip, mask):
    """Subnet for ip/mask, or raise ValueError if it is not a small private LAN."""
    net = ipaddress.IPv4Interface(f"{ip}/{mask}").network
    if not net.is_private or net.is_loopback or net.is_link_local:
        raise ValueError(f"{net} is not a private LAN range; refusing to scan")
    if net.prefixlen < MIN_PREFIX:
        raise ValueError(f"{net} is bigger than /{MIN_PREFIX}; refusing to sweep that many hosts")
    return net


def parse_arp(text, interface_ip, net):
    """Map ip -> mac from `arp -a` output: dynamic entries in this interface's block, inside net."""
    found, in_block = {}, False
    for line in text.splitlines():
        if line.startswith("Interface:"):
            in_block = line.split()[1] == interface_ip
            continue
        parts = line.split()
        if in_block and len(parts) == 3 and parts[2] == "dynamic":
            try:
                ip = ipaddress.IPv4Address(parts[0])
            except ValueError:
                continue
            if ip in net and ip not in (net.network_address, net.broadcast_address):
                found[str(ip)] = normalize_mac(parts[1])
    return found


def normalize_mac(mac):
    return mac.replace("-", ":").upper()


def is_randomized_mac(mac):
    """Locally administered bit set: phones/laptops using a private (random) Wi-Fi address."""
    return bool(int(mac[:2], 16) & 0x02)


def load_oui(path=OUI_FILE):
    table = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        prefix, _, vendor = line.partition(",")
        table[prefix] = vendor
    return table


def lookup_vendor(mac, table):
    if is_randomized_mac(mac):
        return "Random/virtual MAC"
    return table.get(mac.replace(":", "")[:6], "Unknown")


def assess(port, is_gateway=False):
    """Finding for one open port. UPnP only matters much on the router, which forwards ports."""
    service, severity, why = UPNP_DEVICE_RULE if port == 1900 and not is_gateway else PORT_RULES[port]
    return {"port": port, "service": service, "severity": severity, "why": why}


def diff_baseline(baseline, devices):
    """MACs of devices not in the baseline. An empty baseline means first run: nothing is new."""
    if not baseline:
        return set()
    return {d["mac"] for d in devices if d["mac"] not in baseline}


def update_baseline(baseline, devices, accept_new, now):
    """Return the new baseline. First run (or --accept) adds everyone; otherwise only known devices are refreshed."""
    out = dict(baseline)
    add_all = accept_new or not baseline
    for d in devices:
        if d["mac"] in out or add_all:
            entry = out.get(d["mac"], {"first_seen": now})
            entry.update(last_seen=now, last_ip=d["ip"], vendor=d["vendor"], hostname=d["hostname"])
            out[d["mac"]] = entry
    return out


def clean_banner(raw):
    """First line of a banner, printable ASCII only, max 80 chars."""
    text = raw.decode("ascii", errors="replace")
    first = next((ln for ln in text.splitlines() if ln.strip()), "")
    return "".join(c for c in first if c.isprintable() and ord(c) < 128)[:80].strip()


def all_findings(devices):
    rows = [(f, d) for d in devices for f in d["findings"]]
    return sorted(rows, key=lambda r: (SEVERITY_ORDER[r[0]["severity"]], ipaddress.IPv4Address(r[1]["ip"])))


def render_markdown(report):
    md = lambda s: str(s).replace("|", "\\|")
    devices = report["devices"]
    findings = all_findings(devices)
    counts = {s: sum(1 for f, _ in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    lines = [
        f"# LAN security scan: {report['subnet']}",
        "",
        f"Scanned {report['scanned_at']} from {report['scanner_ip']}. "
        f"{len(devices)} devices found. "
        + ", ".join(f"{n} {s.lower()}" for s, n in counts.items() if n) + (" findings." if findings else "No findings."),
        "",
    ]
    if report["first_run"]:
        lines += ["First run: every device was saved to the baseline. Later runs will flag anything new.", ""]
    lines += ["## Findings", ""]
    if findings:
        lines += ["| Severity | Device | Port | Issue | Why it matters |", "|---|---|---|---|---|"]
        for f, d in findings:
            name = d["hostname"] or d["vendor"]
            port = f"{f['port']}/{f['service']}" if f["port"] else "-"
            lines.append(f"| {f['severity']} | {d['ip']} ({md(name)}) | {port} | {md(f.get('banner') or f['service'])} | {md(f['why'])} |")
    else:
        lines.append("Nothing risky found.")
    lines += ["", "## Devices", "", "| IP | MAC | Maker | Hostname | Open ports | Status |", "|---|---|---|---|---|---|"]
    for d in sorted(devices, key=lambda d: ipaddress.IPv4Address(d["ip"])):
        ports = ", ".join(str(p) for p in d["open_ports"]) or "none"
        status = "NEW" if d["new"] else "known"
        if d["ip"] == report["gateway"]:
            status += " (router)"
        lines.append(f"| {d['ip']} | {d['mac']} | {md(d['vendor'])} | {md(d['hostname'] or '-')} | {ports} | {status} |")
    lines += ["", "Only scan networks you own or have permission to scan.", ""]
    return "\n".join(lines)


DASHBOARD_CSS = """
:root{--bg:#f4f6f8;--card:#fff;--ink:#1c2430;--muted:#5d6b7a;--line:#e3e8ee;
--HIGH:#c62828;--MEDIUM:#b26a00;--LOW:#1f6feb;--INFO:#6b7785;--ok:#2e7d32}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 "Segoe UI",system-ui,sans-serif}main{max-width:1100px;margin:auto;padding:28px 20px 48px}
h1{font-size:24px;margin:0}h2{font-size:17px;margin:32px 0 10px}.sub{color:var(--muted);margin:4px 0 22px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:30px;line-height:1.1}.card span{color:var(--muted);font-size:13px}
.card.HIGH b{color:var(--HIGH)}.card.MEDIUM b{color:var(--MEDIUM)}.card.LOW b{color:var(--LOW)}.card.NEW b{color:var(--HIGH)}
.note{background:#e8f1fd;border:1px solid #c6dbf7;border-radius:10px;padding:10px 14px;margin-top:16px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#eef2f6;font-size:13px;color:var(--muted);font-weight:600}tr:last-child td{border-bottom:0}
.pill{display:inline-block;padding:1px 9px;border-radius:99px;color:#fff;font-size:12px;font-weight:600}
.pill.HIGH{background:var(--HIGH)}.pill.MEDIUM{background:var(--MEDIUM)}.pill.LOW{background:var(--LOW)}
.pill.INFO{background:var(--INFO)}.pill.NEW{background:var(--HIGH)}.pill.known{background:var(--ok)}.pill.router{background:#455a64}
code{font:13px Consolas,monospace;color:var(--muted)}td:nth-child(2) code{white-space:nowrap}.empty{padding:16px;color:var(--ok)}
footer{color:var(--muted);font-size:13px;margin-top:28px}
"""


def render_html(report):
    """Self-contained HTML dashboard (no scripts, no external files)."""
    e = lambda s: html.escape(str(s))
    devices = report["devices"]
    findings = all_findings(devices)
    count = lambda sev: sum(1 for f, _ in findings if f["severity"] == sev)
    cards = [("", len(devices), "devices found"), ("NEW", sum(d["new"] for d in devices), "new devices"),
             ("HIGH", count("HIGH"), "high risk"), ("MEDIUM", count("MEDIUM"), "medium risk"), ("LOW", count("LOW"), "low risk")]
    out = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
           f"<title>LAN scan {e(report['subnet'])}</title><style>{DASHBOARD_CSS}</style></head><body><main>",
           f"<h1>LAN security scan</h1><p class='sub'>{e(report['subnet'])} &middot; scanned {e(report['scanned_at'].replace('T', ' '))}"
           f" from {e(report['scanner_ip'])}</p><div class='cards'>"]
    out += [f"<div class='card {c}'><b>{n}</b><span>{label}</span></div>" for c, n, label in cards]
    out.append("</div>")
    if report["first_run"]:
        out.append("<p class='note'>First run: every device was saved as known. Next time, anything new gets flagged.</p>")
    out.append("<h2>Findings</h2>")
    if findings:
        out.append("<table><tr><th>Risk</th><th>Device</th><th>Port</th><th>What answered</th><th>Why it matters</th></tr>")
        for f, d in findings:
            port = f"{f['port']} {f['service']}" if f["port"] else "-"
            out.append(f"<tr><td><span class='pill {f['severity']}'>{f['severity']}</span></td>"
                       f"<td>{e(d['ip'])}<br><code>{e(d['hostname'] or d['vendor'])}</code></td><td>{e(port)}</td>"
                       f"<td><code>{e(f.get('banner') or f['service'])}</code></td><td>{e(f['why'])}</td></tr>")
        out.append("</table>")
    else:
        out.append("<table><tr><td class='empty'>Nothing risky found.</td></tr></table>")
    out.append("<h2>Devices</h2><table><tr><th>IP</th><th>MAC</th><th>Maker</th><th>Hostname</th><th>Open ports</th><th>Status</th></tr>")
    for d in sorted(devices, key=lambda d: ipaddress.IPv4Address(d["ip"])):
        status = "<span class='pill NEW'>NEW</span>" if d["new"] else "<span class='pill known'>known</span>"
        if d["ip"] == report["gateway"]:
            status += " <span class='pill router'>router</span>"
        out.append(f"<tr><td>{e(d['ip'])}</td><td><code>{e(d['mac'])}</code></td><td>{e(d['vendor'])}</td>"
                   f"<td>{e(d['hostname'] or '-')}</td><td>{e(', '.join(map(str, d['open_ports'])) or 'none')}</td><td>{status}</td></tr>")
    out.append("</table><footer>Only scan networks you own or have permission to scan.</footer></main></body></html>")
    return "\n".join(out)


# ---------- I/O (talks to the network and the OS) ----------

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace").stdout


def detect_network():
    """Local IP of the interface that holds the default route, its subnet, and gateway."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("8.8.8.8", 80))  # UDP connect sends no packet; it just picks the outgoing interface
    ip = s.getsockname()[0]
    s.close()
    mask, gateway = adapter_info(run(["ipconfig"]), ip)
    if not mask:
        raise SystemExit(f"Could not find the subnet mask for {ip} in ipconfig output")
    return ip, local_network(ip, mask), gateway


def ping(ip):
    subprocess.run(["ping", "-n", "1", "-w", "500", ip], capture_output=True)


def resolve(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def check_port(ip, port):
    """Return (open, banner). A banner is only read, never acted on."""
    try:
        with socket.create_connection((ip, port), timeout=0.8) as s:
            s.settimeout(1.0)
            if port in (80, 8080):
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            if port == 443:
                return True, ""
            try:
                raw = s.recv(512)
            except OSError:
                return True, ""
            if port in (80, 8080):  # show the Server header if there is one
                server = re.search(rb"^Server:\s*(.+)$", raw, re.M | re.I)
                raw = server.group(1) if server else raw
            return True, clean_banner(raw)
    except OSError:
        return False, ""


def ssdp_responders(local_ip, net, wait=3.0):
    """{ip: SERVER header} for hosts in net that answer a UPnP discovery (SSDP M-SEARCH on UDP 1900)."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n').encode()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((local_ip, 0))
    s.settimeout(0.5)
    s.sendto(msg, ("239.255.255.250", 1900))
    found, end = {}, time.time() + wait
    while time.time() < end:
        try:
            data, (ip, _) = s.recvfrom(2048)
            if ipaddress.IPv4Address(ip) in net:
                server = re.search(rb"^SERVER:\s*(.+)$", data, re.M | re.I)
                found.setdefault(ip, clean_banner(server.group(1)) if server else "")
        except OSError:
            pass
    s.close()
    return found


def scan(local_ip, net, gateway):
    hosts = [str(h) for h in net.hosts() if str(h) != local_ip]
    print(f"Sweeping {net} ({len(hosts)} addresses)...")
    with ThreadPoolExecutor(WORKERS) as pool:
        list(pool.map(ping, hosts))  # replies don't matter; pinging fills the ARP table
        live = parse_arp(run(["arp", "-a"]), local_ip, net)
        print(f"{len(live)} devices answered. Checking ports...")
        ips = sorted(live, key=ipaddress.IPv4Address)
        names = dict(zip(ips, pool.map(resolve, ips)))
        jobs = [(ip, p) for ip in ips for p in TCP_PORTS]
        results = dict(zip(jobs, pool.map(lambda j: check_port(*j), jobs)))
    upnp = ssdp_responders(local_ip, net)
    oui = load_oui()
    devices = []
    for ip in ips:
        open_ports = [p for p in TCP_PORTS if results[(ip, p)][0]] + ([1900] if ip in upnp else [])
        findings = []
        for p in open_ports:
            f = assess(p, ip == gateway)
            f["banner"] = upnp[ip] if p == 1900 else results[(ip, p)][1]
            findings.append(f)
        devices.append({"ip": ip, "mac": live[ip], "vendor": lookup_vendor(live[ip], oui),
                        "hostname": names[ip], "open_ports": sorted(open_ports), "findings": findings})
    return devices


def main(argv=None):
    ap = argparse.ArgumentParser(description="Scan your own LAN for devices and risky open ports.")
    ap.add_argument("--out", default=str(HERE / "reports"), help="folder for the report files")
    ap.add_argument("--baseline", default=str(HERE / "baseline.json"), help="known-devices file")
    ap.add_argument("--accept", action="store_true", help="add NEW devices from this scan to the baseline")
    ap.add_argument("--no-browser", action="store_true", help="don't open the dashboard when done")
    args = ap.parse_args(argv)

    local_ip, net, gateway = detect_network()
    devices = scan(local_ip, net, gateway)

    base_path = Path(args.baseline)
    baseline = json.loads(base_path.read_text()) if base_path.exists() else {}
    new = diff_baseline(baseline, devices)
    for d in devices:
        d["new"] = d["mac"] in new
        if d["new"]:
            d["findings"].insert(0, {"port": None, "service": "New device", "severity": "MEDIUM", "why": NEW_DEVICE_WHY})
    now = datetime.now().isoformat(timespec="seconds")
    base_path.write_text(json.dumps(update_baseline(baseline, devices, args.accept, now), indent=2))

    report = {"scanned_at": now, "scanner_ip": local_ip, "subnet": str(net), "gateway": gateway,
              "first_run": not baseline, "devices": devices}
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = now.replace(":", "").replace("-", "")
    (out / f"scan-{stamp}.json").write_text(json.dumps(report, indent=2))
    md_path = out / f"scan-{stamp}.md"
    md_path.write_text(render_markdown(report), encoding="utf-8")
    html_path = out / f"scan-{stamp}.html"
    html_path.write_text(render_html(report), encoding="utf-8")
    print(render_markdown(report))
    print(f"Dashboard: {html_path}")
    if not args.no_browser:
        webbrowser.open(html_path.as_uri())


if __name__ == "__main__":
    main()

"""Build data/oui.csv: a small subset of the IEEE OUI registry (home/SOHO brands only).

Run once at development time, never at scan time:
    python tools/build_oui.py path/to/oui.txt
oui.txt is the IEEE MA-L registry (https://standards-oui.ieee.org/oui/oui.txt);
the netaddr package ships a copy at netaddr/eui/oui.txt.
"""
import re
import sys
from pathlib import Path

# Makers you are likely to meet on a home or small-office network.
KEYWORDS = [
    "apple", "samsung", "huawei", "honor device", "xiaomi", "oppo", "vivo mobile", "oneplus",
    "realme", "motorola", "nokia", "zte", "sony", "lg electronics", "hisense", "tcl",
    "google", "amazon", "microsoft", "intel corp", "realtek", "qualcomm", "mediatek",
    "broadcom", "espressif", "raspberry pi", "hewlett packard", "hp inc", "dell", "lenovo",
    "asustek", "acer", "tp-link", "d-link", "netgear", "tenda", "mercusys", "ubiquiti",
    "mikrotik", "routerboard", "cisco", "linksys", "zyxel", "draytek", "synology", "qnap",
    "hikvision", "dahua", "roku", "nintendo", "canon", "epson", "brother industries",
    "sonos", "tuya", "shenzhen bilian", "liteon", "azurewave", "murata",
]

LINE = re.compile(r"^([0-9A-F]{6})\s+\(base 16\)\s+(.+?)\s*$")


def main(src):
    rows = {}
    for line in Path(src).read_text(encoding="utf-8", errors="replace").splitlines():
        m = LINE.match(line)
        if m and any(k in m.group(2).lower() for k in KEYWORDS):
            rows[m.group(1)] = m.group(2).replace(",", "")
    out = Path(__file__).resolve().parent.parent / "data" / "oui.csv"
    out.write_text("".join(f"{p},{v}\n" for p, v in sorted(rows.items())), encoding="utf-8")
    print(f"wrote {len(rows)} prefixes to {out}")


if __name__ == "__main__":
    main(sys.argv[1])

import ipaddress
import unittest

import lan_scanner as ls

# Made-up sample output (documentation-style addresses and MACs).
IPCONFIG = """
Windows IP Configuration


Ethernet adapter Ethernet:

   Media State . . . . . . . . . . . : Media disconnected

Wireless LAN adapter Wi-Fi:

   Connection-specific DNS Suffix  . : lan
   IPv4 Address. . . . . . . . . . . : 192.168.50.23
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : fe80::1%4
                                       192.168.50.1

Ethernet adapter vEthernet (Default Switch):

   IPv4 Address. . . . . . . . . . . : 172.20.0.1
   Subnet Mask . . . . . . . . . . . : 255.255.240.0
   Default Gateway . . . . . . . . . :
"""

ARP = """
Interface: 192.168.50.23 --- 0x4
  Internet Address      Physical Address      Type
  192.168.50.1          00-11-22-33-44-55     dynamic
  192.168.50.40         b8-27-eb-12-34-56     dynamic
  192.168.50.255        ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static

Interface: 172.20.0.1 --- 0x29
  Internet Address      Physical Address      Type
  172.20.0.9            aa-bb-cc-dd-ee-ff     dynamic
"""

NET = ipaddress.IPv4Network("192.168.50.0/24")


class SubnetTests(unittest.TestCase):
    def test_adapter_info_picks_right_adapter(self):
        self.assertEqual(ls.adapter_info(IPCONFIG, "192.168.50.23"), ("255.255.255.0", "192.168.50.1"))
        self.assertEqual(ls.adapter_info(IPCONFIG, "172.20.0.1"), ("255.255.240.0", None))

    def test_adapter_info_no_partial_ip_match(self):
        self.assertEqual(ls.adapter_info(IPCONFIG, "192.168.50.2"), (None, None))

    def test_local_network(self):
        self.assertEqual(ls.local_network("192.168.50.23", "255.255.255.0"), NET)
        self.assertEqual(str(ls.local_network("10.1.2.3", "255.255.252.0")), "10.1.0.0/22")

    def test_refuses_public_range(self):
        with self.assertRaises(ValueError):
            ls.local_network("8.8.8.8", "255.255.255.0")
        with self.assertRaises(ValueError):
            ls.local_network("100.64.1.1", "255.255.255.0")  # carrier-grade NAT, not your LAN

    def test_refuses_huge_subnet(self):
        with self.assertRaises(ValueError):
            ls.local_network("10.0.0.5", "255.255.0.0")


class ArpTests(unittest.TestCase):
    def test_parse_arp_keeps_only_this_interface_dynamic_hosts(self):
        self.assertEqual(ls.parse_arp(ARP, "192.168.50.23", NET), {
            "192.168.50.1": "00:11:22:33:44:55",
            "192.168.50.40": "B8:27:EB:12:34:56",
        })

    def test_parse_arp_wrong_interface_is_empty(self):
        self.assertEqual(ls.parse_arp(ARP, "10.9.9.9", NET), {})


class VendorTests(unittest.TestCase):
    TABLE = {"B827EB": "Raspberry Pi Foundation"}

    def test_known_vendor(self):
        self.assertEqual(ls.lookup_vendor("B8:27:EB:12:34:56", self.TABLE), "Raspberry Pi Foundation")

    def test_unknown_vendor(self):
        self.assertEqual(ls.lookup_vendor("00:11:22:33:44:55", self.TABLE), "Unknown")

    def test_randomized_mac(self):
        self.assertTrue(ls.is_randomized_mac("DA:A1:19:00:00:01"))
        self.assertFalse(ls.is_randomized_mac("B8:27:EB:12:34:56"))
        self.assertEqual(ls.lookup_vendor("DA:A1:19:00:00:01", self.TABLE), "Random/virtual MAC")

    def test_bundled_oui_file_loads(self):
        table = ls.load_oui()
        self.assertEqual(table["B827EB"], "Raspberry Pi Foundation")
        self.assertGreater(len(table), 1000)


class SeverityTests(unittest.TestCase):
    def test_every_checked_port_has_a_rule(self):
        for port in ls.TCP_PORTS + [1900]:
            f = ls.assess(port)
            self.assertIn(f["severity"], ls.SEVERITY_ORDER)
            self.assertTrue(f["why"])

    def test_remote_access_is_high(self):
        for port in (23, 3389, 5900):
            self.assertEqual(ls.assess(port)["severity"], "HIGH")
        self.assertEqual(ls.assess(443)["severity"], "INFO")

    def test_upnp_matters_more_on_the_router(self):
        self.assertEqual(ls.assess(1900, is_gateway=True)["severity"], "MEDIUM")
        self.assertEqual(ls.assess(1900)["severity"], "LOW")

    def test_clean_banner(self):
        self.assertEqual(ls.clean_banner(b"220 (vsFTPd 3.0.3)\r\nmore\r\n"), "220 (vsFTPd 3.0.3)")
        self.assertEqual(ls.clean_banner(b"\xff\xfb\x01\xff\xfb\x03"), "")  # telnet negotiation bytes


class BaselineTests(unittest.TestCase):
    DEVICES = [
        {"ip": "192.168.50.1", "mac": "00:11:22:33:44:55", "vendor": "Unknown", "hostname": ""},
        {"ip": "192.168.50.40", "mac": "B8:27:EB:12:34:56", "vendor": "Raspberry Pi Foundation", "hostname": "pi"},
    ]

    def test_first_run_flags_nothing_and_saves_everyone(self):
        self.assertEqual(ls.diff_baseline({}, self.DEVICES), set())
        self.assertEqual(set(ls.update_baseline({}, self.DEVICES, False, "t1")), {d["mac"] for d in self.DEVICES})

    def test_new_device_is_flagged_and_not_auto_trusted(self):
        baseline = {"00:11:22:33:44:55": {"first_seen": "t0"}}
        self.assertEqual(ls.diff_baseline(baseline, self.DEVICES), {"B8:27:EB:12:34:56"})
        updated = ls.update_baseline(baseline, self.DEVICES, False, "t1")
        self.assertNotIn("B8:27:EB:12:34:56", updated)
        self.assertEqual(updated["00:11:22:33:44:55"], {"first_seen": "t0", "last_seen": "t1",
                                                       "last_ip": "192.168.50.1", "vendor": "Unknown", "hostname": ""})

    def test_accept_adds_new_device(self):
        baseline = {"00:11:22:33:44:55": {"first_seen": "t0"}}
        self.assertIn("B8:27:EB:12:34:56", ls.update_baseline(baseline, self.DEVICES, True, "t1"))


class ReportTests(unittest.TestCase):
    def test_render_markdown_sorts_by_severity(self):
        report = {"scanned_at": "2026-01-01T10:00:00", "scanner_ip": "192.168.50.23", "subnet": "192.168.50.0/24",
                  "gateway": "192.168.50.1", "first_run": False, "devices": [
                      {"ip": "192.168.50.1", "mac": "00:11:22:33:44:55", "vendor": "Unknown", "hostname": "",
                       "open_ports": [443], "new": False, "findings": [dict(ls.assess(443), banner="")]},
                      {"ip": "192.168.50.40", "mac": "B8:27:EB:12:34:56", "vendor": "Raspberry Pi", "hostname": "pi",
                       "open_ports": [23], "new": True, "findings": [dict(ls.assess(23), banner="login|")]},
                  ]}
        md = ls.render_markdown(report)
        self.assertLess(md.index("| HIGH |"), md.index("| INFO |"))
        self.assertIn("login\\|", md)  # pipes escaped so the table doesn't break
        self.assertIn("NEW", md)
        self.assertIn("known (router)", md)

    def test_render_html_escapes_device_text(self):
        report = {"scanned_at": "2026-01-01T10:00:00", "scanner_ip": "192.168.50.23", "subnet": "192.168.50.0/24",
                  "gateway": "192.168.50.1", "first_run": False, "devices": [
                      {"ip": "192.168.50.40", "mac": "B8:27:EB:12:34:56", "vendor": "Raspberry Pi",
                       "hostname": "<script>x</script>", "open_ports": [23], "new": True,
                       "findings": [dict(ls.assess(23), banner="<b>login</b>")]}]}
        page = ls.render_html(report)
        self.assertNotIn("<script>x", page)  # a hostile hostname or banner can't run code in the dashboard
        self.assertIn("&lt;b&gt;login&lt;/b&gt;", page)
        self.assertIn("pill HIGH", page)
        self.assertIn("pill NEW", page)


if __name__ == "__main__":
    unittest.main()

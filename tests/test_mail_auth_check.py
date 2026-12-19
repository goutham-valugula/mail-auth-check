import io
import json
import os
import struct
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mail_auth_check as mac  # noqa: E402

KEY_1024 = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDYcMQIBRBTRDUD6OdVs+08rZxBV0JiPJ2QVJsRdZtSwxKRrfoxGij5pNfTMIpY7GwdUyTcZwssIGa844TO7iygbNWXVYhTz/WpSAb4UauhWIJ1BBY8JRFrN9AP5OD2mswTO5rQALiE3qwu5SoOzm/p2rWsi3S3jb2uqnvDkomrKwIDAQAB"
KEY_2048 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAq3Edo/bxA14Je1vcktc5hm76D4HvhzPkt/2z96Uo2E8tzbS/6XFfQh+Bo6L+SOBFuZK0wYApUEj3EvFot7fWueX0+29p8zryLCVFSuTYyI/n8EpBzUkyxxJrtiwI0tIOXGU9uZFFZEIYMKfPvXDorMgEz1olHyHA/CLLz5CPBbasujKWwF5vE8W43GHZGpqHRp47FHuma5CgKGM6p/R7NvyV6XGtAL9Wjt2MNWOVq1vcqpa+W8+DqNZ8+34RHVgy46NPGvKCNBbqQMY7U0rLMEap5FNQckm2yUb54ObsvyECs4oZVp4ERD/gLTmreE0W7VgYv6GxYFyZbrgopi/55QIDAQAB"


class FakeDNS:
    def __init__(self, records):
        self.records = {(k[0].lower(), k[1]): v for k, v in records.items()}
        self.asked = []

    def query(self, name, rtype, strict=False):
        self.asked.append((name, rtype))
        val = self.records.get((name.lower(), rtype), [])
        if isinstance(val, mac.NXDomain) and not strict:
            return []
        if isinstance(val, Exception):
            raise val
        return val


GOOD = {
    ("example.com", "MX"): ["10 mx1.mail.example.net"],
    ("example.com", "TXT"): ["google-site-verification=abc", "v=spf1 include:_spf.mail.example.net -all"],
    ("_spf.mail.example.net", "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
    ("s1._domainkey.example.com", "TXT"): [f"v=DKIM1; k=rsa; p={KEY_2048}"],
    ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=20261201"],
    ("_smtp._tls.example.com", "TXT"): ["v=TLSRPTv1; rua=mailto:tls@example.com"],
}


def areas(report, sev=None):
    return [f["area"] for f in report.findings if sev is None or f["severity"] == sev]


class TestGrades(unittest.TestCase):
    def test_well_configured_domain_gets_an_a(self):
        r = mac.audit("example.com", FakeDNS(GOOD), ["s1"], fetch_policy=False)
        self.assertEqual(r.grade()[1], "A", r.findings)
        self.assertEqual(r.records["dkim_selectors_found"], ["s1"])
        self.assertEqual(r.records["spf_dns_lookups"], 1)

    def test_bare_domain_fails(self):
        r = mac.audit("bare.example", FakeDNS({("bare.example", "MX"): ["10 mx.bare.example"]}), ["s1"], False)
        self.assertIn("SPF", areas(r, "high"))
        self.assertIn("DMARC", areas(r, "high"))
        self.assertIn(r.grade()[1], ("D", "F"))


class TestSPF(unittest.TestCase):
    def spf(self, record, extra=None):
        recs = {("d.example", "TXT"): [record]}
        recs.update(extra or {})
        r = mac.Report("d.example")
        mac.check_spf(r, FakeDNS(recs), "d.example")
        return r

    def test_plus_all_is_high(self):
        self.assertEqual(self.spf("v=spf1 +all").findings[0]["severity"], "high")

    def test_bare_all_counts_as_pass_all(self):
        self.assertEqual(self.spf("v=spf1 ip4:192.0.2.1 all").findings[0]["severity"], "high")

    def test_softfail_is_fine(self):
        self.assertEqual(self.spf("v=spf1 ip4:192.0.2.1 ~all").findings, [])

    def test_two_spf_records(self):
        r = mac.Report("d.example")
        mac.check_spf(r, FakeDNS({("d.example", "TXT"): ["v=spf1 -all", "v=spf1 ~all"]}), "d.example")
        self.assertIn("2 SPF records", r.findings[0]["finding"])

    def test_lookup_limit_follows_includes(self):
        extra = {(f"i{n}.example", "TXT"): [f"v=spf1 a mx include:j{n}.example -all"] for n in range(4)}
        extra.update({(f"j{n}.example", "TXT"): ["v=spf1 ip4:192.0.2.1 -all"] for n in range(4)})
        rec = "v=spf1 " + " ".join(f"include:i{n}.example" for n in range(4)) + " -all"
        r = self.spf(rec, extra)
        self.assertTrue(any("16 DNS lookups" in f["finding"] for f in r.findings), r.findings)

    def test_include_loop_does_not_hang(self):
        r = self.spf("v=spf1 include:loop.example -all",
                     {("loop.example", "TXT"): ["v=spf1 include:d.example include:loop.example -all"]})
        self.assertLess(r.records["spf_dns_lookups"], 10)

    def test_ptr_and_missing_include(self):
        found = [f["finding"] for f in self.spf("v=spf1 ptr include:gone.example -all").findings]
        self.assertTrue(any("ptr" in f for f in found))
        self.assertTrue(any("gone.example" in f for f in found))


class TestDMARC(unittest.TestCase):
    def dmarc(self, rec):
        r = mac.Report("d.example")
        mac.check_dmarc(r, FakeDNS({("_dmarc.d.example", "TXT"): [rec]}), "d.example")
        return r

    def test_policies(self):
        self.assertEqual(self.dmarc("v=DMARC1; p=none; rua=mailto:a@d.example").findings[0]["severity"], "medium")
        self.assertEqual(self.dmarc("v=DMARC1; p=quarantine; rua=mailto:a@d.example").findings[0]["severity"], "low")
        self.assertEqual(self.dmarc("v=DMARC1; p=reject; rua=mailto:a@d.example").findings, [])
        self.assertEqual(self.dmarc("v=DMARC1; p=bogus").findings[0]["severity"], "high")

    def test_subdomain_and_pct(self):
        msgs = " ".join(f["finding"] for f in self.dmarc("v=DMARC1; p=reject; sp=none; pct=20").findings)
        self.assertIn("sp=none", msgs)
        self.assertIn("20%", msgs)
        self.assertIn("rua", msgs)


class TestDKIM(unittest.TestCase):
    def test_key_sizes(self):
        self.assertEqual(mac.rsa_bits(KEY_1024), 1024)
        self.assertEqual(mac.rsa_bits(KEY_2048), 2048)

    def test_weak_key_and_test_mode(self):
        dns = FakeDNS({("old._domainkey.d.example", "TXT"): [f"v=DKIM1; t=y; p={KEY_1024}"]})
        r = mac.Report("d.example")
        mac.check_dkim(r, dns, "d.example", ["old"])
        msgs = " ".join(f["finding"] for f in r.findings)
        self.assertIn("1024-bit", msgs)
        self.assertIn("test mode", msgs)

    def test_none_found_explains_selectors(self):
        r = mac.Report("d.example")
        mac.check_dkim(r, FakeDNS({}), "d.example", ["a", "b"])
        self.assertIn("--dkim-selector", r.findings[0]["fix"])

    def test_revoked_and_ed25519(self):
        dns = FakeDNS({("rev._domainkey.d.example", "TXT"): ["v=DKIM1; p="],
                       ("ed._domainkey.d.example", "TXT"): ["v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="]})
        r = mac.Report("d.example")
        mac.check_dkim(r, dns, "d.example", ["rev", "ed"])
        self.assertEqual([f["severity"] for f in r.findings], ["info"])


class TestOther(unittest.TestCase):
    def test_no_mx_domain_skips_mta_sts_nags(self):
        dns = FakeDNS({("parked.example", "TXT"): ["v=spf1 -all"], ("_dmarc.parked.example", "TXT"): ["v=DMARC1; p=reject; rua=mailto:x@y.example"]})
        r = mac.audit("parked.example", dns, ["s1"], False)
        self.assertNotIn("MTA-STS", areas(r))
        self.assertNotIn("TLS-RPT", areas(r))

    def test_dns_error_is_reported_not_raised(self):
        dns = FakeDNS({("d.example", "MX"): ["10 mx.d.example"], ("_dmarc.d.example", "TXT"): mac.DNSError("timeout")})
        r = mac.audit("d.example", dns, ["s1"], False)
        self.assertTrue(any(f["area"] == "DMARC" and "Not checked" in f["finding"] for f in r.findings))

    def test_missing_domain_is_not_graded(self):
        r = mac.audit("typo.example", FakeDNS({("typo.example", "MX"): mac.NXDomain("x")}), ["s1"], False)
        self.assertEqual(r.grade(), (None, "?"))
        self.assertIn("does not exist", r.error)

    def test_dns_failure_is_not_graded(self):
        r = mac.audit("d.example", FakeDNS({("d.example", "MX"): mac.DNSError("timeout")}), ["s1"], False)
        self.assertEqual(r.grade()[1], "?")
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = mac.main(["d.example", "--no-fetch"], resolver=FakeDNS({("d.example", "MX"): mac.DNSError("timeout")}))
        self.assertEqual(code, 2)
        self.assertIn("not graded", buf.getvalue())

    def test_tags(self):
        self.assertEqual(mac.tags("v=DMARC1; p=reject;rua=mailto:a@b"), {"v": "DMARC1", "p": "reject", "rua": "mailto:a@b"})


class TestWire(unittest.TestCase):
    def test_parse_txt_and_mx_with_compression(self):
        q = mac.encode_name("example.com")
        header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 2, 0, 0)
        question = q + struct.pack(">HH", 16, 1)
        txt = b"\x05hello\x06 world"
        ans1 = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(txt)) + txt
        mx_rdata = struct.pack(">H", 10) + b"\x02mx\xc0\x0c"
        ans2 = b"\xc0\x0c" + struct.pack(">HHIH", 15, 1, 300, len(mx_rdata)) + mx_rdata
        pkt = header + question + ans1 + ans2
        self.assertEqual(mac.parse_response(pkt, 0x1234, 16), ["hello world"])
        self.assertEqual(mac.parse_response(pkt, 0x1234, 15), ["10 mx.example.com"])

    def test_nxdomain_raises(self):
        pkt = struct.pack(">HHHHHH", 7, 0x8183, 0, 0, 0, 0)
        with self.assertRaises(mac.NXDomain):
            mac.parse_response(pkt, 7, 16)

    def test_nodata_is_empty(self):
        pkt = struct.pack(">HHHHHH", 7, 0x8180, 0, 0, 0, 0)
        self.assertEqual(mac.parse_response(pkt, 7, 16), [])

    def test_id_mismatch(self):
        with self.assertRaises(mac.DNSError):
            mac.parse_response(struct.pack(">HHHHHH", 8, 0x8180, 0, 0, 0, 0), 7, 16)

    def test_bad_name(self):
        with self.assertRaises(mac.DNSError):
            mac.encode_name("a..b")


class TestCli(unittest.TestCase):
    def test_json_and_fail_on(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = mac.main(["example.com", "bare.example", "--format", "json", "--no-fetch",
                             "--dkim-selector", "s1", "--fail-on", "high"], resolver=FakeDNS(GOOD))
        data = json.loads(buf.getvalue())
        self.assertEqual([d["grade"] for d in data][0], "A")
        self.assertEqual(code, 1)

    def test_markdown_summary_table(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            mac.main(["example.com", "other.example", "--no-fetch", "--dkim-selector", "s1"], resolver=FakeDNS(GOOD))
        self.assertIn("| example.com | A |", buf.getvalue())


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""mail-auth-check: grade a domain's email security records (MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI).

One file, Python 3.11+ standard library only. It only reads public DNS records and,
for MTA-STS, the public policy file over HTTPS. It sends no email.

    python3 mail_auth_check.py example.com
    python3 mail_auth_check.py example.com example.org --format json
    python3 mail_auth_check.py example.com --dkim-selector s2024 --fail-on high
    python3 mail_auth_check.py example.com --doh https://cloudflare-dns.com/dns-query
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import random
import re
import socket
import struct
import sys
import urllib.parse
import urllib.request

__version__ = "1.0.0"
TYPES = {"A": 1, "MX": 15, "TXT": 16, "AAAA": 28, "CNAME": 5}
SEVERITY = ["info", "low", "medium", "high"]
COMMON_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "mail",
                    "dkim", "smtp", "mx", "email", "zoho", "mandrill", "mxvault", "everlytickey1", "sig1"]


class DNSError(Exception):
    pass


class NXDomain(DNSError):
    """The name does not exist in DNS."""


# ---------------------------------------------------------------- DNS

class Resolver:
    """Tiny stub resolver: UDP with TCP fallback, or DNS-over-HTTPS (JSON API)."""

    def __init__(self, server=None, doh=None, timeout=4.0):
        self.doh, self.timeout = doh, timeout
        self.server = server or self._system_server()
        self.cache = {}

    @staticmethod
    def _system_server():
        try:
            with open("/etc/resolv.conf", encoding="utf-8") as fh:
                for line in fh:
                    p = line.split()
                    if len(p) >= 2 and p[0] == "nameserver":
                        return p[1]
        except OSError:
            pass
        return "1.1.1.1"

    def query(self, name, rtype, strict=False):
        """Return a list of answer strings for name/rtype.

        [] means no such record. With strict=True a name that does not exist raises NXDomain.
        """
        key = (name.lower().rstrip("."), rtype)
        if key not in self.cache:
            try:
                self.cache[key] = self._doh(*key) if self.doh else self._wire(*key)
            except NXDomain as exc:
                self.cache[key] = exc
        val = self.cache[key]
        if isinstance(val, NXDomain):
            if strict:
                raise val
            return []
        return val

    # DNS-over-HTTPS, JSON flavour (Cloudflare, Google and others)
    def _doh(self, name, rtype):
        url = f"{self.doh}?{urllib.parse.urlencode({'name': name, 'type': rtype})}"
        req = urllib.request.Request(url, headers={"accept": "application/dns-json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.load(resp)
        except (OSError, ValueError) as exc:
            raise DNSError(f"DoH query for {name} {rtype} failed: {exc}") from exc
        if data.get("Status") == 3:
            raise NXDomain(f"{name} does not exist")
        if data.get("Status") != 0:
            raise DNSError(f"DoH answered status {data.get('Status')} for {name} {rtype}")
        out = []
        for ans in data.get("Answer", []):
            if ans.get("type") != TYPES[rtype]:
                continue
            val = ans.get("data", "")
            if rtype == "TXT":
                val = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', val)) or val
                val = re.sub(r"\\(.)", r"\1", val)
            out.append(val.rstrip(".") if rtype in ("MX", "CNAME") else val)
        return out

    # Classic DNS over UDP/TCP port 53
    def _wire(self, name, rtype):
        qid = random.randint(0, 0xFFFF)
        q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack(">HH", TYPES[rtype], 1)
        fam = socket.AF_INET6 if ":" in self.server else socket.AF_INET
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.settimeout(self.timeout)
                s.sendto(q, (self.server, 53))
                data = s.recv(4096)
            if data[2] & 0x02:  # truncated, retry over TCP
                with socket.create_connection((self.server, 53), timeout=self.timeout) as s:
                    s.sendall(struct.pack(">H", len(q)) + q)
                    ln = struct.unpack(">H", _recv_exact(s, 2))[0]
                    data = _recv_exact(s, ln)
        except OSError as exc:
            raise DNSError(f"DNS query for {name} {rtype} to {self.server} failed: {exc}") from exc
        return parse_response(data, qid, TYPES[rtype])


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("connection closed")
        buf += chunk
    return buf


def encode_name(name):
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if label else b""
        if not raw or len(raw) > 63:
            raise DNSError(f"invalid name {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def read_name(data, off):
    labels, jumped, end, hops = [], False, off, 0
    while True:
        ln = data[off]
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | data[off + 1]
            if not jumped:
                end = off + 2
            off, jumped, hops = ptr, True, hops + 1
            if hops > 30:
                raise DNSError("compression loop")
            continue
        if ln == 0:
            if not jumped:
                end = off + 1
            return ".".join(labels), end
        labels.append(data[off + 1: off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln


def parse_response(data, qid, qtype):
    rid, flags, qd, an = struct.unpack(">HHHH", data[:8])
    if rid != qid:
        raise DNSError("response id mismatch")
    rcode = flags & 0x0F
    if rcode == 3:
        raise NXDomain("name does not exist")
    if rcode != 0:
        raise DNSError(f"DNS server returned rcode {rcode}")
    off = 12
    for _ in range(qd):
        _, off = read_name(data, off)
        off += 4
    out = []
    for _ in range(an):
        _, off = read_name(data, off)
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[off: off + 10])
        off += 10
        rdata = data[off: off + rdlen]
        if rtype == qtype:
            if rtype == 16:
                parts, i = [], 0
                while i < len(rdata):
                    parts.append(rdata[i + 1: i + 1 + rdata[i]].decode("utf-8", "replace"))
                    i += 1 + rdata[i]
                out.append("".join(parts))
            elif rtype == 15:
                pref = struct.unpack(">H", rdata[:2])[0]
                host, _ = read_name(data, off + 2)
                out.append(f"{pref} {host}")
            elif rtype == 1:
                out.append(socket.inet_ntop(socket.AF_INET, rdata))
            elif rtype == 28:
                out.append(socket.inet_ntop(socket.AF_INET6, rdata))
        off += rdlen
    return out


# ---------------------------------------------------------------- helpers

def tags(record):
    """Parse 'k=v; k2=v2' tag lists (DMARC, DKIM, MTA-STS, TLS-RPT)."""
    out = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def rsa_bits(p_b64):
    """Modulus size of an RSA public key given as base64 DER (SubjectPublicKeyInfo or RSAPublicKey)."""
    der = base64.b64decode(re.sub(r"\s", "", p_b64) + "===")

    def tlv(buf, i):
        tag, ln = buf[i], buf[i + 1]
        i += 2
        if ln & 0x80:
            n = ln & 0x7F
            ln = int.from_bytes(buf[i:i + n], "big")
            i += n
        return tag, buf[i:i + ln], i + ln

    def first_int(buf):
        i = 0
        while i < len(buf):
            tag, val, i = tlv(buf, i)
            if tag == 0x02:
                return val
            if tag == 0x30:
                got = first_int(val)
                if got is not None:
                    return got
            if tag == 0x03:  # BIT STRING: skip unused-bits byte
                got = first_int(val[1:])
                if got is not None:
                    return got
        return None

    n = first_int(der)
    if n is None:
        raise ValueError("no RSA modulus found")
    return len(n.lstrip(b"\x00")) * 8


class Report:
    def __init__(self, domain):
        self.domain, self.findings, self.records, self.error = domain, [], {}, None

    def add(self, sev, area, msg, fix=""):
        self.findings.append({"severity": sev, "area": area, "finding": msg, "fix": fix})

    def grade(self):
        if self.error:
            return None, "?"
        score = 100 - sum({"high": 25, "medium": 10, "low": 3, "info": 0}[f["severity"]] for f in self.findings)
        score = max(score, 0)
        return score, ("A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F")


# ---------------------------------------------------------------- checks

def check_mx(r, dns, d):
    mx = dns.query(d, "MX", strict=True)
    r.records["mx"] = mx
    if not mx:
        r.add("info", "MX", "No MX records: this domain does not receive mail",
              "If it should not send mail either, publish SPF 'v=spf1 -all' and DMARC p=reject to stop spoofing")
        return False
    if any(m.split()[1] in ("", ".") for m in mx if len(m.split()) == 2) or mx == ["0 "]:
        r.add("info", "MX", "Null MX: domain declares it accepts no mail")
        return False
    return True


def spf_lookups(dns, record, depth=0, seen=None):
    """Count DNS-querying terms per RFC 7208 4.6.4, following include and redirect."""
    seen = seen or set()
    count, notes = 0, []
    for term in record.split()[1:]:
        t = term.lstrip("+-~?").lower()
        mech = re.split(r"[:=/]", t, 1)[0]
        if mech in ("include", "a", "mx", "ptr", "exists", "redirect"):
            count += 1
            if mech == "ptr":
                notes.append("ptr")
            if mech in ("include", "redirect") and depth < 10:
                target = t.split(":" if mech == "include" else "=", 1)[1] if (":" in t or "=" in t) else ""
                if target and "%" not in target and target not in seen:
                    seen.add(target)
                    sub = [x for x in dns.query(target, "TXT") if x.lower().startswith("v=spf1")]
                    if not sub:
                        notes.append(f"missing:{target}")
                    else:
                        c, n = spf_lookups(dns, sub[0], depth + 1, seen)
                        count += c
                        notes += n
    return count, notes


def check_spf(r, dns, d):
    spf = [t for t in dns.query(d, "TXT") if t.lower().startswith("v=spf1")]
    r.records["spf"] = spf
    if not spf:
        r.add("high", "SPF", "No SPF record", "Publish a TXT record such as 'v=spf1 include:<your mail provider> -all'")
        return
    if len(spf) > 1:
        r.add("high", "SPF", f"{len(spf)} SPF records (receivers treat this as an error)", "Merge them into one record")
        return
    rec = spf[0]
    allq = re.search(r"\s([+\-~?]?)all\b", rec)
    if not allq:
        if "redirect=" not in rec.lower():
            r.add("medium", "SPF", "SPF has no 'all' mechanism, so unlisted senders are neutral", "End the record with -all or ~all")
    elif allq.group(1) in ("", "+"):
        r.add("high", "SPF", "SPF ends in +all: anyone may send as this domain", "Change +all to -all or ~all")
    elif allq.group(1) == "?":
        r.add("medium", "SPF", "SPF ends in ?all (neutral), which gives no protection", "Change ?all to ~all, then -all")
    count, notes = spf_lookups(dns, rec)
    r.records["spf_dns_lookups"] = count
    if count > 10:
        r.add("high", "SPF", f"SPF needs {count} DNS lookups (limit 10): it fails as permerror",
              "Remove unused includes or flatten the record")
    elif count >= 9:
        r.add("low", "SPF", f"SPF uses {count} of 10 allowed DNS lookups", "Leave headroom before adding another provider")
    if "ptr" in notes:
        r.add("low", "SPF", "SPF uses the ptr mechanism, which RFC 7208 says not to use", "Replace ptr with ip4, ip6 or include")
    for n in notes:
        if n.startswith("missing:"):
            r.add("medium", "SPF", f"SPF includes {n[8:]}, which has no SPF record", "Remove or fix that include")


def check_dmarc(r, dns, d):
    recs = [t for t in dns.query(f"_dmarc.{d}", "TXT") if t.lower().startswith("v=dmarc1")]
    r.records["dmarc"] = recs
    if not recs:
        r.add("high", "DMARC", "No DMARC record", "Publish _dmarc TXT 'v=DMARC1; p=none; rua=mailto:<reports address>' and tighten over time")
        return
    if len(recs) > 1:
        r.add("high", "DMARC", "More than one DMARC record (receivers ignore both)", "Keep a single record")
        return
    t = tags(recs[0])
    p = t.get("p", "").lower()
    if p not in ("none", "quarantine", "reject"):
        r.add("high", "DMARC", f"DMARC policy p={p or '(missing)'} is invalid", "Set p=none, quarantine or reject")
    elif p == "none":
        r.add("medium", "DMARC", "DMARC is monitoring only (p=none): spoofed mail is still delivered",
              "Review reports, then move to p=quarantine and p=reject")
    elif p == "quarantine":
        r.add("low", "DMARC", "DMARC p=quarantine: spoofed mail goes to spam rather than being rejected", "Move to p=reject when reports are clean")
    pct = t.get("pct", "100")
    if pct.isdigit() and int(pct) < 100 and p in ("quarantine", "reject"):
        r.add("low", "DMARC", f"DMARC applies to only {pct}% of failing mail", "Raise pct to 100")
    if t.get("sp", "").lower() == "none" and p in ("quarantine", "reject"):
        r.add("medium", "DMARC", "Subdomains are not protected (sp=none)", "Remove sp or set it to quarantine or reject")
    if "rua" not in t:
        r.add("low", "DMARC", "No aggregate report address (rua), so you cannot see who sends as you",
              "Add rua=mailto:<reports address>")


def check_dkim(r, dns, d, selectors):
    found = {}
    for sel in selectors:
        try:
            recs = dns.query(f"{sel}._domainkey.{d}", "TXT")
        except DNSError:
            continue
        rec = next((x for x in recs if "p=" in x), None)
        if rec:
            found[sel] = rec
    r.records["dkim_selectors_found"] = sorted(found)
    if not found:
        r.add("medium", "DKIM", f"No DKIM key found for the {len(selectors)} selector(s) tried",
              "DKIM selectors cannot be listed from DNS: pass the real one with --dkim-selector (see a received message's DKIM-Signature s= tag)")
        return
    for sel, rec in found.items():
        t = tags(rec)
        if not t.get("p"):
            r.add("info", "DKIM", f"Selector {sel} is revoked (empty p=)")
            continue
        if t.get("k", "rsa").lower() == "ed25519":
            continue
        try:
            bits = rsa_bits(t["p"])
        except (ValueError, IndexError, base64.binascii.Error):
            r.add("medium", "DKIM", f"Selector {sel} has a key that cannot be parsed", "Check the p= value for copy errors")
            continue
        if bits < 1024:
            r.add("high", "DKIM", f"Selector {sel} uses a {bits}-bit RSA key", "Rotate to a 2048-bit key")
        elif bits < 2048:
            r.add("low", "DKIM", f"Selector {sel} uses a {bits}-bit RSA key", "Rotate to 2048-bit at the next key change")
        if t.get("t", "").lower().split(":")[0] == "y":
            r.add("low", "DKIM", f"Selector {sel} is in test mode (t=y)", "Remove t=y once signing is verified")


def check_mta_sts(r, dns, d, fetch, receives_mail):
    recs = [t for t in dns.query(f"_mta-sts.{d}", "TXT") if t.lower().startswith("v=stsv1")]
    r.records["mta_sts"] = recs
    if not recs:
        if receives_mail:
            r.add("low", "MTA-STS", "No MTA-STS: senders may deliver to you without verified TLS",
                  "Publish _mta-sts TXT and a policy at https://mta-sts.<domain>/.well-known/mta-sts.txt")
        return
    if not fetch:
        return
    url = f"https://mta-sts.{d}/.well-known/mta-sts.txt"
    try:
        with urllib.request.urlopen(url, timeout=6) as resp:
            body = resp.read(8192).decode("utf-8", "replace")
    except OSError as exc:
        r.add("medium", "MTA-STS", f"MTA-STS record exists but the policy could not be fetched ({exc.__class__.__name__})",
              "Serve the policy over HTTPS with a valid certificate for mta-sts.<domain>")
        return
    pol = dict((k.strip().lower(), v.strip()) for k, _, v in (l.partition(":") for l in body.splitlines()) if v)
    r.records["mta_sts_policy_mode"] = pol.get("mode")
    if pol.get("mode") == "testing":
        r.add("low", "MTA-STS", "MTA-STS is in testing mode", "Switch to mode: enforce once TLS-RPT reports are clean")
    elif pol.get("mode") not in ("enforce", "testing", "none"):
        r.add("medium", "MTA-STS", "MTA-STS policy has no valid mode", "Set mode: enforce")


def check_tlsrpt(r, dns, d, receives_mail):
    recs = [t for t in dns.query(f"_smtp._tls.{d}", "TXT") if t.lower().startswith("v=tlsrptv1")]
    r.records["tls_rpt"] = recs
    if not recs and receives_mail:
        r.add("info", "TLS-RPT", "No TLS-RPT: you get no reports of TLS delivery failures",
              "Publish _smtp._tls TXT 'v=TLSRPTv1; rua=mailto:<reports address>'")


def check_bimi(r, dns, d):
    recs = [t for t in dns.query(f"default._bimi.{d}", "TXT") if t.lower().startswith("v=bimi1")]
    r.records["bimi"] = recs


def audit(domain, dns, selectors=None, fetch_policy=True):
    d = domain.strip().lower().rstrip(".")
    r = Report(d)
    receives = True
    try:
        receives = check_mx(r, dns, d)
    except NXDomain:
        r.error = f"{d} does not exist in DNS (NXDOMAIN). Check the spelling, or your resolver."
        return r
    except DNSError as exc:
        r.error = f"DNS lookup failed, so nothing was checked: {exc}"
        return r
    for area, fn in (("SPF", lambda: check_spf(r, dns, d)),
                     ("DMARC", lambda: check_dmarc(r, dns, d)),
                     ("DKIM", lambda: check_dkim(r, dns, d, selectors or COMMON_SELECTORS)),
                     ("MTA-STS", lambda: check_mta_sts(r, dns, d, fetch_policy, receives)),
                     ("TLS-RPT", lambda: check_tlsrpt(r, dns, d, receives)),
                     ("BIMI", lambda: check_bimi(r, dns, d))):
        try:
            fn()
        except DNSError as exc:
            r.add("info", area, f"Not checked: {exc}")
    order = {s: i for i, s in enumerate(reversed(SEVERITY))}
    r.findings.sort(key=lambda f: order[f["severity"]])
    return r


def to_markdown(reports):
    out = ["# Email security check", ""]
    if len(reports) > 1:
        out += ["| Domain | Grade | Score | High | Medium |", "|---|---|---|---|---|"]
        for r in reports:
            s, g = r.grade()
            out.append(f"| {r.domain} | {g} | {s if s is not None else '-'} | {sum(f['severity']=='high' for f in r.findings)} | "
                       f"{sum(f['severity']=='medium' for f in r.findings)} |")
        out.append("")
    for r in reports:
        s, g = r.grade()
        rec = r.records
        if r.error:
            out += [f"## {r.domain}: not graded", "", f"{r.error}", ""]
            continue
        out += [f"## {r.domain}: grade {g} ({s}/100)", "",
                f"- **MX:** {', '.join(rec.get('mx') or []) or 'none'}",
                f"- **SPF:** `{rec['spf'][0]}`" if rec.get("spf") else "- **SPF:** none",
                f"- **DMARC:** `{rec['dmarc'][0]}`" if rec.get("dmarc") else "- **DMARC:** none",
                f"- **DKIM selectors found:** {', '.join(rec.get('dkim_selectors_found') or []) or 'none of those tried'}",
                f"- **MTA-STS:** {rec.get('mta_sts_policy_mode') or ('record only' if rec.get('mta_sts') else 'none')}",
                f"- **TLS-RPT:** {'yes' if rec.get('tls_rpt') else 'none'}",
                f"- **BIMI:** {'yes' if rec.get('bimi') else 'none'}", ""]
        if r.findings:
            out += ["| Severity | Area | Finding | Fix |", "|---|---|---|---|"]
            out += [f"| {f['severity']} | {f['area']} | {f['finding']} | {f['fix']} |" for f in r.findings]
        else:
            out.append("No issues found.")
        out.append("")
    out.append(f"_mail-auth-check {__version__}. Reads public DNS only._")
    return "\n".join(out)


def main(argv=None, resolver=None):
    ap = argparse.ArgumentParser(prog="mail_auth_check", description="Grade a domain's email security DNS records.")
    ap.add_argument("domains", nargs="*", help="domains to check")
    ap.add_argument("-f", "--file", help="file with one domain per line")
    ap.add_argument("--dkim-selector", action="append", default=[], metavar="SEL",
                    help="DKIM selector to check (repeatable); default tries common ones")
    ap.add_argument("--resolver", help="DNS server IP (default: from /etc/resolv.conf)")
    ap.add_argument("--doh", help="use DNS-over-HTTPS JSON API, e.g. https://cloudflare-dns.com/dns-query")
    ap.add_argument("--no-fetch", action="store_true", help="do not fetch the MTA-STS policy over HTTPS")
    ap.add_argument("--format", choices=["markdown", "json"], default="markdown")
    ap.add_argument("--fail-on", choices=SEVERITY, help="exit 1 if any finding is at or above this severity")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)
    domains = list(a.domains)
    if a.file:
        with open(a.file, encoding="utf-8") as fh:
            domains += [l.strip() for l in fh if l.strip() and not l.startswith("#")]
    if not domains:
        ap.error("give at least one domain")
    dns = resolver or Resolver(server=a.resolver, doh=a.doh or os.environ.get("MAIL_AUTH_DOH"))
    reports = [audit(d, dns, a.dkim_selector or None, not a.no_fetch) for d in domains]
    if a.format == "json":
        print(json.dumps([{"domain": r.domain, "score": r.grade()[0], "grade": r.grade()[1], "error": r.error,
                           "records": r.records, "findings": r.findings} for r in reports], indent=2))
    else:
        print(to_markdown(reports))
    if a.fail_on:
        t = SEVERITY.index(a.fail_on)
        failing = any(SEVERITY.index(f["severity"]) >= t for r in reports for f in r.findings)
        return 1 if failing or any(r.error for r in reports) else 0
    return 2 if any(r.error for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())

# mail-auth-check: check SPF, DKIM and DMARC for any domain

<p align="center">
  <img src="assets/banner.svg" alt="mail-auth-check: grade any domain's email security (SPF, DKIM, DMARC, MTA-STS, TLS-RPT) with a plain fix for every problem" width="100%">
</p>

<p align="center">
  <strong>Is your domain easy to spoof? Find out in one command.</strong><br>
  A free, open-source email security checker that grades SPF, DKIM, DMARC, MTA-STS and TLS-RPT from A to F and tells you exactly what to fix.
</p>

<p align="center">
  <a href="https://github.com/goutham-valugula/mail-auth-check/actions/workflows/test.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/goutham-valugula/mail-auth-check/test.yml?branch=main&style=for-the-badge&label=tests"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-4fb3ff?style=for-the-badge">
  <img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-zero-5ee7c8?style=for-the-badge">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-a78bfa?style=for-the-badge"></a>
  <a href="https://github.com/goutham-valugula/mail-auth-check/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/goutham-valugula/mail-auth-check?style=for-the-badge&color=ffb547"></a>
</p>

<p align="center">
  <a href="https://goutham-valugula.github.io/mail-auth-check/"><strong>Website</strong></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#run-it-every-week">Run it weekly</a> ·
  <a href="#faq">FAQ</a>
</p>

---

## Why this exists

Anyone can send an email that *says* it's from your domain. Three DNS records decide whether the world believes it:

- **SPF** lists the servers allowed to send your mail.
- **DKIM** signs each message so it can't be altered on the way.
- **DMARC** tells Gmail, Outlook and everyone else what to do with mail that fails those checks, and sends you reports about it.

Gmail, Yahoo and Outlook.com now require high-volume senders to have all three, and smaller senders without them are more likely to be filtered. Without them, your invoices can land in spam and scammers can send "payment details changed" emails that look exactly like yours. Most small businesses have never checked, and most free web checkers test one domain at a time.

**mail-auth-check** checks one domain or a hundred in a few seconds, gives each a grade, and writes the fix in plain English. It's one Python file with no dependencies, so it runs anywhere Python does.

## Quick start

```bash
curl -O https://raw.githubusercontent.com/goutham-valugula/mail-auth-check/main/mail_auth_check.py
python3 mail_auth_check.py yourdomain.com
```

That's it. No sign-up, no API key, nothing to install.

Check a whole list, or get JSON for your own scripts:

```bash
python3 mail_auth_check.py -f domains.txt
python3 mail_auth_check.py yourdomain.com --format json
```

## What you get

```text
## example.com: grade C (71/100)

- MX: 10 mx1.mail.example.net
- SPF: `v=spf1 include:_spf.mail.example.net ?all`
- DMARC: `v=DMARC1; p=none`
- DKIM selectors found: s1

| Severity | Area    | Finding                                                        | Fix                                                  |
|----------|---------|----------------------------------------------------------------|------------------------------------------------------|
| medium   | SPF     | SPF ends in ?all (neutral), which gives no protection          | Change ?all to ~all, then -all                       |
| medium   | DMARC   | DMARC is monitoring only (p=none): spoofed mail is still delivered | Review reports, then move to p=quarantine and p=reject |
| low      | DMARC   | No aggregate report address (rua)                              | Add rua=mailto:<reports address>                     |
| low      | DKIM    | Selector s1 uses a 1024-bit RSA key                            | Rotate to 2048-bit at the next key change            |
| low      | MTA-STS | No MTA-STS: senders may deliver to you without verified TLS    | Publish _mta-sts TXT and a policy file               |
```

Every problem comes with a severity and a fix you can hand straight to whoever manages your DNS.

## What it checks

| Record | What it looks for |
|---|---|
| **MX** | Whether the domain receives mail at all. Parked domains get advice on blocking spoofing. |
| **SPF** | Missing or duplicate records, `+all` / `?all` / no `all`, the 10-lookup limit (it follows every `include` and `redirect`), the deprecated `ptr`, includes that no longer exist |
| **DMARC** | Missing or duplicate records, `p=none` / `quarantine` / `reject`, `pct` below 100, unprotected subdomains (`sp=none`), no report address |
| **DKIM** | Keys for your selectors (or common ones), RSA key size, revoked keys, test mode |
| **MTA-STS** | Record present, policy reachable over HTTPS, `testing` versus `enforce` |
| **TLS-RPT** | Whether you get reports when encrypted delivery to you fails |
| **BIMI** | Whether a brand logo record exists (for information only) |

Each domain gets a score out of 100 and a grade from **A** to **F**. If a domain doesn't exist or DNS fails, it's marked **not graded** rather than given a misleading F.

## Who it's for

- **Business owners** who want to know if their domain can be spoofed.
- **IT admins and MSPs** looking after many client domains.
- **Consultants** who want a clear, client-friendly report for an email security review.
- **Developers** who need a check in CI after DNS changes.

## Options

```
mail_auth_check.py DOMAIN [DOMAIN ...] [options]

-f, --file FILE          one domain per line (# comments allowed)
--dkim-selector SEL      DKIM selector to check, repeatable (default: tries common ones)
--resolver IP            DNS server to ask (default: your system's)
--doh URL                use a DNS-over-HTTPS JSON endpoint instead of port 53
--no-fetch               don't fetch the MTA-STS policy over HTTPS
--format markdown|json   output format
--fail-on high|medium|low|info
                         exit 1 if any finding is at or above this severity
```

Exit codes: `0` checked, `1` a finding at or above `--fail-on`, `2` a domain could not be checked.

## Run it every week

DNS changes break email quietly. [examples/github-actions-weekly.yml](examples/github-actions-weekly.yml) checks your list of domains every Monday and fails the run, so GitHub emails you, if anything serious appears. The full report lands in the run summary.

## FAQ

**Does it send any email or touch my mail server?**
No. It only reads public DNS records and the public MTA-STS policy file. Anyone on the internet can see the same records.

**Why does it say "No DKIM key found" when I know I have DKIM?**
DNS can't list DKIM selectors, so the tool guesses common names. To find yours, open an email from your domain, view the original message, and look for `s=` in the `DKIM-Signature` header. Then run `--dkim-selector thatname`.

**My domain never sends email. What should it look like?**
Publish `v=spf1 -all` and a DMARC record with `p=reject`. That tells receivers to bin anything claiming to be from you. The tool recognises this and won't nag you about MTA-STS.

**Is a grade A a guarantee?**
No. It means the published records are in good shape. It can't see your mail server's settings or whether your staff click phishing links.

## Run the tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT. Free for personal and commercial use.

---

<p align="center">Built by <a href="https://github.com/goutham-valugula">Gautix</a> · If it helped you, a ⭐ helps others find it.</p>

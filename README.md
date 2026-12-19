# mail-auth-check

Grade any domain's email security in one command: SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI and MX, with a plain-English fix for every problem.

```bash
curl -O https://raw.githubusercontent.com/goutham-valugula/mail-auth-check/main/mail_auth_check.py
python3 mail_auth_check.py yourdomain.com
```

One Python file, standard library only. No account, no API key, nothing to install.

## Why

Large mailbox providers now expect bulk senders to have SPF, DKIM and DMARC in place, and a domain without DMARC can be spoofed in phishing that looks like it came from you. Most small businesses have never checked. This tool tells you, or your client, exactly where they stand in a few seconds, and is easy to run weekly so a DNS change never quietly breaks mail.

## What it checks

| Record | What it looks for |
|---|---|
| **MX** | Whether the domain receives mail at all (parked domains get advice to block spoofing) |
| **SPF** | Missing or duplicate records, `+all` / `?all` / no `all`, the 10 DNS-lookup limit (follows every `include` and `redirect`), deprecated `ptr`, includes that no longer exist |
| **DMARC** | Missing or duplicate records, `p=none` / `quarantine` / `reject`, `pct` below 100, unprotected subdomains (`sp=none`), no report address |
| **DKIM** | Keys for the selectors you give (or common ones), RSA key size, revoked keys, test mode |
| **MTA-STS** | Record present, policy reachable over HTTPS, `testing` versus `enforce` |
| **TLS-RPT** | Whether you get reports of TLS delivery failures |
| **BIMI** | Whether a BIMI record exists (informational) |

Every finding has a severity and a fix. Each domain gets a score out of 100 and a grade from A to F. If a domain doesn't exist in DNS or DNS fails, it's reported as **not graded**, never as a misleadingly low grade.

## Example

```text
$ python3 mail_auth_check.py example.com --dkim-selector s1

## example.com: grade C (71/100)

- MX: 10 mx1.mail.example.net
- SPF: `v=spf1 include:_spf.mail.example.net ?all`
- DMARC: `v=DMARC1; p=none`
- DKIM selectors found: s1

| Severity | Area | Finding | Fix |
|---|---|---|---|
| medium | SPF | SPF ends in ?all (neutral), which gives no protection | Change ?all to ~all, then -all |
| medium | DMARC | DMARC is monitoring only (p=none): spoofed mail is still delivered | Review reports, then move to p=quarantine and p=reject |
| low | DMARC | No aggregate report address (rua) ... | Add rua=mailto:<reports address> |
| low | DKIM | Selector s1 uses a 1024-bit RSA key | Rotate to 2048-bit at the next key change |
| low | MTA-STS | No MTA-STS ... | Publish _mta-sts TXT and a policy ... |
```

## Options

```
mail_auth_check.py DOMAIN [DOMAIN ...] [options]

-f, --file FILE          one domain per line (# comments allowed)
--dkim-selector SEL      DKIM selector to check, repeatable (default: tries common ones)
--resolver IP            DNS server to ask (default: from /etc/resolv.conf)
--doh URL                use a DNS-over-HTTPS JSON endpoint instead of port 53
--no-fetch               don't fetch the MTA-STS policy over HTTPS
--format markdown|json   output format
--fail-on high|medium|low|info
                         exit 1 if any finding is at or above this severity
```

Exit codes: `0` checked, `1` a finding at or above `--fail-on`, `2` a domain could not be checked.

### Finding your DKIM selector

DNS can't list DKIM selectors, so the tool tries common ones. For an exact answer, open any email the domain sent, view the original message, and find the `s=` value in the `DKIM-Signature` header. Pass it with `--dkim-selector`.

## Run it every week

[examples/github-actions-weekly.yml](examples/github-actions-weekly.yml) checks a list of domains every Monday and fails the run (so GitHub emails you) if anything high appears. Works well for MSPs and consultants watching many client domains.

## Notes

- It only reads public DNS records and the public MTA-STS policy file. It sends no email and touches no mail server.
- Grades are a quick guide, not a compliance certificate. A domain that never sends mail and publishes `v=spf1 -all` and `p=reject` is doing the right thing.
- DKIM results depend on the selectors tried; "none found" usually means "selector not known", not "no DKIM".

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT

# sshkey-audit

Offline SSH public key inventory and authorized_keys auditor: parses collected `authorized_keys` files, `.pub` keys and OpenSSH certificates from scratch, prints `ssh-keygen -lf` style fingerprints, and flags weak keys, leavers, sprawl, unrestricted root keys and risky certificates.

![Overview of the HTML report on the synthetic demo fleet](docs/overview-light.png)

- Pure Python standard library, no dependencies, Python 3.11+.
- Works on files you already collected. It never connects to a host and never reads your own `~/.ssh`.
- Outputs text, JSON, CSV and a single-file HTML report (no network requests, light and dark theme).

## Quickstart

```sh
pip install -e .
sshkey-audit demo                                   # audit the built-in synthetic fleet
sshkey-audit demo --format html -o report.html      # same, as the HTML report
sshkey-audit scan fleet/ --roster roster.csv --as-of 2026-12-01 --format json -o audit.json --fail-on high
sshkey-audit fingerprint id_ed25519.pub             # same line format as ssh-keygen -lf
sshkey-audit fingerprint -E md5 authorized_keys
```

`scan` options: `--format text|json|csv|inventory-csv|html`, `-o FILE`, `--fail-on high|medium|low|info|none` (exit code 1 when a finding at or above that level exists), `--as-of YYYY-MM-DD`, `--manifest`, `--rsa2048 low|info|off`, `--sprawl-threshold N` (default 5), `--max-cert-days N` (default 365), `--admin-users root,admin,...`, `--service-pattern REGEX`.

### Input layout

```text
fleet/
  web01.corp.example/
    root/authorized_keys
    deploy/authorized_keys
    alice/id_ed25519-cert.pub      # certificates: any *-cert.pub
  _pubkeys/new-hire.pub            # loose *.pub files go into the inventory
```

Files in another layout can be mapped with `--manifest manifest.csv` (columns `file,host,user`, paths relative to the scan directory).

The roster is a CSV with `key,owner,team,status,end_date,temporary,added`. `key` is either a fingerprint (`SHA256:...` or `MD5:...`) or an exact key comment. `status` is `active` or `left`; a past `end_date` counts as left. `temporary` (yes/no) marks keys that must carry `expiry-time`. `added` gives the key age in the inventory.

## Checks

| ID | Severity | What it flags |
|----|----------|---------------|
| SKA001 | high | DSA (`ssh-dss`) key |
| SKA002 | high | RSA key under 2048 bits |
| SKA003 | low (configurable: info, off) | RSA key of 2048 bits |
| SKA004 | info | ECDSA key (NIST curve), noted once per key |
| SKA005 | info | RSA key: whether SHA-1 (`ssh-rsa`) or SHA-2 (`rsa-sha2-256/512`) signatures are used is negotiated per connection and cannot be read from the key |
| SKA010 | high | Key data does not decode (bad base64, truncated or malformed blob) |
| SKA011 | high | Key type on the line does not match the type inside the blob |
| SKA012 | medium | Invalid line: bad options syntax, unknown option, bad `expiry-time` (sshd skips such lines) |
| SKA013 | low | Key type this tool does not decode |
| SKA014 | info | Unusual key parameters (even RSA exponent, compressed EC point, short certificate nonce) |
| SKA020 | medium | One key trusted by many accounts (sprawl, default 5 or more) |
| SKA021 | high | Same key matched to different roster owners, or comments naming different people |
| SKA030 | medium | Key not in the roster (only with `--roster`) |
| SKA031 | high | Key owned by someone with status `left` or a past end date, one finding per deployment |
| SKA040 | high | Root or admin account key without `from=` |
| SKA041 | medium | Service account key with no options (suggest `restrict` plus `command=`) |
| SKA050 | medium | `expiry-time` already in the past (stale line) |
| SKA051 | medium | Temporary key (roster flag or comment like temp, contractor) without `expiry-time` |
| SKA060 | info | `cert-authority` line: the trusted CA, per host, and whether `principals=` limits it |
| SKA070 | medium | Certificate expired |
| SKA071 | low | Certificate not yet valid |
| SKA072 | medium | Certificate valid longer than `--max-cert-days`, or forever |
| SKA073 | high (user) / medium (host) | Certificate with no principals, which means any principal of that type |
| SKA080 | high / medium | `permitopen="*:*"` or `permitlisten` with any host and port (high); a single wildcard (medium) |
| SKA081 | medium | Agent forwarding still allowed on a root or admin key (no `restrict` or `no-agent-forwarding`) |
| SKA090 | info | Comment contains an email-like string: reported as an owner hint, never validated |
| SKA091 | low | Same key twice in one file |

Every finding has `id, severity, title, host, user, line, fingerprint, source, evidence, fix`. The inventory lists each distinct key, where it is deployed, its roster owner and team, its status and its age when the roster has an `added` date.

## What gets parsed

- **authorized_keys grammar** per the sshd(8) AUTHORIZED_KEYS FILE FORMAT section: comma separated options, quoted values with `\"` escapes (so `from="10.0.0.0/8,!10.0.0.5"` and `command="echo \"hi\""` work), case-insensitive option names, repeatable `permitopen`, `permitlisten` and `environment`, `expiry-time` in `YYYYMMDD[Z]` or `YYYYMMDDHHMM[SS][Z]`, comments, blank lines, BOMs and CRLF. Invalid lines are kept with their line number and the reason.
- **Key blobs** in SSH wire format (RFC 4253 string and mpint): `ssh-rsa` (modulus bit length), `ssh-dss`, `ecdsa-sha2-nistp256/384/521` (curve name checked against the type), `ssh-ed25519` and `ssh-ed448` (RFC 8709), and the FIDO types `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` (OpenSSH PROTOCOL.u2f). The type inside the blob must match the type on the line, and trailing bytes are an error.
- **Certificates** (`*-cert-v01@openssh.com` and the draft's `*-cert` names): nonce, key fields, serial, role, key id, principals, validity window, critical options, extensions and the signing CA's fingerprint. **Signatures are not verified.**
- **Fingerprints** match `ssh-keygen -lf`: `SHA256:` plus unpadded base64 of SHA-256 over the blob, or `MD5:` plus colon hex. For a certificate, the fingerprint is of the certified key, which is what `ssh-keygen` prints.

## Fingerprint worked example

GitHub publishes its Ed25519 host key and fingerprint, so it makes a public known-answer test:

```text
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
```

1. Base64-decode the second field. That gives the 51-byte blob
   `0000000b 7373682d65643235353139 00000020 e32aaa79...7d18a265`:
   a 4-byte length 11, the string `ssh-ed25519`, a 4-byte length 32, then the 32-byte public key.
2. SHA-256 of those 51 bytes is `f83898df0bef57a4...e14bc23aa5`.
3. Base64 of the digest is `+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU=`. Drop the `=` padding and add the prefix:
   `SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU`, the value GitHub lists.

```text
$ sshkey-audit fingerprint github.pub
256 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU no comment (ED25519)
$ sshkey-audit fingerprint -E md5 github.pub
256 MD5:65:96:2d:fc:e8:d5:a9:11:64:0c:0f:ea:00:6e:5b:bd no comment (ED25519)
```

The test suite checks all three GitHub host keys (Ed25519, ECDSA, RSA 3072) for both hashes, recomputes SHA-256 and MD5 by hand for each synthetic key type, and parses the annotated ECDSA certificate example from the IETF SSH certificate draft. On the RSA, Ed25519 and FIDO Ed25519 demo keys, the output was also compared line for line with `ssh-keygen -lf` from OpenSSH 10.2p1. That `ssh-keygen` rejects the demo's synthetic EC points, DSA keys and filler-signed certificates, as it should, so those are covered by the vectors above instead.

## Sample output

From `sshkey-audit demo` (full text in [docs/example-report.txt](docs/example-report.txt), also [JSON](docs/example-report.json), [CSV](docs/example-findings.csv) and [HTML](docs/example-report.html)):

```text
sshkey-audit  root=fleet  as-of=2026-12-01
80 files, 94 key lines (4 invalid), 40 unique keys, 12 hosts, 73 accounts, 5 certificates, 2 trusted CAs
findings: 21 high, 36 medium, 10 low, 45 info
signatures: not verified (certificates are parsed, not checked)

== HIGH (21) ==
SKA001 legacy01/root:5  SHA256:YMGdKkczkkU1mmoNuv67ti241kTkFssN74miXN7l7C0
    DSA key: ssh-dss key, 1024 bits
    fix: Replace with an Ed25519 key. OpenSSH disables ssh-dss by default and has removed DSA support.
SKA021 fleet-wide  SHA256:UPJjuKmCQ5IOzPnuo7hyyIsK9ds0PlSvHufgz4jx/tk
    Same key used by different owners: roster owners ivy.chen, jack.moore all match this key
    fix: Issue separate keys per person; a shared private key cannot be attributed or revoked per person.
SKA031 db02/root:2  SHA256:Ouj8fD7XC+7eQO6ojossPSE0tDESGXwbN0mMN7pGECM
    Key belongs to someone who has left: owner dan.kim (status left)
    fix: Remove the key from every host listed and rotate anything it could reach.
SKA073 build01/jenkins:1  SHA256:Ygc88hXyBHTQNT1p7pxaifyqInQ2rlUvlSXp6f13jV8
    Certificate has no principals: key id 'jenkins-any', serial 1003: user certificate with no principals (valid for any user)
    fix: Reissue with explicit principals; an empty list means any principal of that type.
```

![Findings view in dark mode](docs/findings-dark.png)

The HTML report has five views: overview, findings (severity filter and search), key inventory (key by host matrix), owners and certificates (with trusted CAs per host). It uses system fonts, respects `prefers-reduced-motion`, follows the system theme and has a light/dark toggle.

## Demo data

`demo/generate.py` writes a synthetic fleet: 12 hosts under `corp.example`, about 30 account names, 40 distinct keys, `cert-authority` lines for two CAs, five certificates and a roster with leavers. `tools/make_docs.py` rebuilds `docs/` and the screenshots (headless Edge).

**Every demo key is a synthetic byte string, not a usable key.** Each one is derived from a fixed label with SHA-256: RSA moduli are random odd numbers of the stated size (not products of two primes), Ed25519 keys are 32 arbitrary bytes, EC points are `0x04` followed by arbitrary bytes, and certificate signatures are filler. No private key exists for any of them, and the repository contains no private key material. Hosts are `*.corp.example` and emails are `@corp.example`.

## Honest limits

- **Not affiliated with OpenSSH or OpenBSD.** This is an independent tool; their manual pages and protocol notes are cited only as references.
- **Offline collection only.** You gather the files (from config management, a backup, or a collection script) and point the tool at the copy. It does not log in anywhere.
- **No signature verification.** Certificates are parsed, and their CA is identified by fingerprint, but the CA signature is not checked. Treat certificate findings as "what the file claims".
- **No sshd_config analysis.** `AuthorizedKeysFile`, `TrustedUserCAKeys`, `PubkeyAcceptedAlgorithms`, `AuthorizedPrincipalsFile` and similar settings change what actually works; use a separate sshd configuration auditor for that.
- **No private key handling.** It never reads, writes or asks for private keys, and does not inspect agents or `known_hosts`.
- **SHA-1 use is not visible.** An `ssh-rsa` key can sign with SHA-1 or SHA-2; that depends on the client and server, not the key.
- `expiry-time` without a `Z` suffix is read as UTC. sshd uses the server's local time zone, which a collected copy does not record.
- Owner matching is only as good as the roster. Comment emails are hints, never proof.
- Demo data is synthetic and the findings it shows are planted.

## References

- sshd(8), AUTHORIZED_KEYS FILE FORMAT: https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT
- ssh-keygen(1), fingerprint hash options: https://man.openbsd.org/ssh-keygen.1
- RFC 4253, SSH transport, `ssh-rsa` and `ssh-dss` key formats: https://www.rfc-editor.org/rfc/rfc4253
- RFC 8709, Ed25519 and Ed448 public keys for SSH: https://www.rfc-editor.org/rfc/rfc8709
- SSH certificate format (IETF draft, includes the example certificate used in tests): https://www.ietf.org/archive/id/draft-ietf-sshm-cert-02.txt
- OpenSSH PROTOCOL.certkeys, the earlier certificate description (empty principals means any principal): https://raw.githubusercontent.com/openssh/openssh-portable/41ab0ccecd68232e196efae5e224b31ca104c423/PROTOCOL.certkeys
- OpenSSH PROTOCOL.u2f, FIDO key formats: https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL.u2f
- GitHub's SSH key fingerprints (test vectors): https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints and https://api.github.com/meta

## Related projects

- [ssh-audit-lite](https://github.com/chasebuilds/ssh-audit-lite): offline OpenSSH config auditor
- [secretscan](https://github.com/chasebuilds/secretscan): secret scanner

## License

MIT, see [LICENSE](LICENSE).

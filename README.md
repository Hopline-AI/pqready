# pqready

pqready finds quantum-vulnerable cryptography. It probes TLS and SSH endpoints, including mail and directory services
behind STARTTLS, and inventories certificates, keys and crypto settings on disk. Output is text, an HTML report, a
CycloneDX 1.6 CBOM or JSON, with a fix line for each finding.

It is one static binary. It connects only to the hosts you list, and local mode makes no network connections.

## Install

Download a binary for Linux, macOS or Windows from the [releases page](https://github.com/Hopline-AI/pqready/releases).
Each release has a `SHA256SUMS` file, and each binary has a signed build provenance attestation that ties it to the
commit and CI run that built it:

```sh
gh attestation verify pqready-linux-amd64 --repo Hopline-AI/pqready
```

Or build it with Go 1.27 or later:

```sh
go install github.com/Hopline-AI/pqready@latest
```

## Use

```sh
pqready example.com smtp://mail.example.com ssh://bastion.example.com
pqready -p 443,22,587 10.20.0.0/24       # a range, several ports
pqready -f targets.txt -policy cnsa2 -html report.html -cbom inventory.cdx.json -json scan.json
pqready local /etc/ssh /etc/nginx /etc/pki /opt/app/conf
pqready diff last-month.json scan.json   # exits 1 if a new HIGH finding appeared
```

Scan only systems you own or are authorised to test.

### Targets

`host`, `host:port`, `[ipv6]:port` or a CIDR range (IPv4 up to /16, IPv6 up to /112), optionally with a
scheme: `https`, `ssh`, `smtps`, `imaps`, `pop3s`, `ftps`, `ldaps`, or for STARTTLS `smtp`, `imap`, `pop3`, `ftp`,
`ldap`, `postgres`. Without a scheme the port decides: 22 is SSH; 25 and 587 SMTP, 143 IMAP, 110 POP3, 21 FTP, 389 LDAP
and 5432 PostgreSQL use STARTTLS; any other port is TLS. The default port is 443. `-p` sets the ports for targets
given without one. In a targets file (`-f`), `#` starts a comment.

### Local mode

Reads PEM and DER certificates and keys, OpenSSH keys and `authorized_keys`, JKS, JCEKS and PKCS#12
keystores, and the TLS and SSH settings in sshd, nginx, Apache, HAProxy, OpenSSL and Java config files. It records a
key's algorithm and size, never the key. It does not guess passwords; a password-protected part is reported as
`UNKNOWN`.

## Sample output

```
google.com:443  TLS 1.3 · X25519MLKEM768 · TLS_AES_128_GCM_SHA256
  post-quantum key exchange: X25519MLKEM768, MLKEM1024
  HIGH     legacy-tls  Accepts TLS 1.0, TLS 1.1, deprecated by RFC 8996.
  HIGH     rsa-key-transport  Accepts RSA key transport (TLS_RSA_* suites), which has no forward secrecy: every recorded session falls with the server's RSA key.
  LOW      classical-auth  Authenticates with a classical ECDSA-P-256 certificate. Expected today; fix key exchange first, then plan ML-DSA certificates.

/etc/ssh/crypto/fips.conf  FILE · 3 settings
  HIGH     kex-pinned-classical  KexAlgorithms on line 10 pins classical key exchange (ecdh-sha2-nistp256). Upgrading OpenSSL or OpenSSH will not turn on post-quantum key exchange while this pin stays; add mlkem768x25519-sha256.

How to fix
  legacy-tls  Disable TLS 1.0 and 1.1 (RFC 8996) and enable TLS 1.3, which hybrid key exchange needs. nginx: ssl_protocols TLSv1.2 TLSv1.3; Apache: SSLProtocol -all +TLSv1.2 +TLSv1.3
  ...
```

[docs/REMEDIATION.md](docs/REMEDIATION.md) has the per-platform detail behind each fix line, with sources.

A full HTML report from a `-redact`ed scan of Hopline's own web and mail endpoints is in
[docs/sample](https://hopline-ai.github.io/pqready/sample/network.html), with its
[CBOM](docs/sample/network.cdx.json).

## What it checks

### TLS

- Which post-quantum key exchanges the server accepts. It offers each of X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024)) and pure MLKEM1024 on its own.
- What a modern client negotiates, and whether the server picks a classical group when offered both.
- Whether a client offering ML-KEM can connect at all. Some middleboxes drop the larger ClientHello; if a
  classical-only client gets through, that is reported.
- Legacy TLS: TLS 1.0 and 1.1, RSA key transport, and RC4, 3DES, NULL, EXPORT and anonymous suites. These probes are
  raw ClientHellos shaped like OpenSSL's, because some servers offer legacy suites only to clients that look old.
- The certificate chain: key and signature algorithms, weak keys, and classical certificates valid past the policy's
  cut-off. CA certificates are judged only when the chain does not verify against public roots (internal PKI),
  because a public CA's certificates follow that CA's migration, not yours.

### SSH

The server's key exchange, host key and cipher lists, read from its first packet (KEXINIT). No login.

### Files

Weak keys and certificates, classical certificates valid past the cut-off, config lines that pin classical
key exchange (which a library upgrade will not fix), and config lines that allow TLS 1.0 or 1.1. A bundle of five or
more self-signed roots counts as a trust store and gets one summary line.

A probe that ends in a TLS alert is a clear "no". A timeout or reset is reported as `UNKNOWN`, never as a pass.
Every probe of an endpoint goes to the IP address its first connection reached, so DNS load balancing cannot mix two
servers into one result.

## Policies

- `nist` (default): any ML-KEM hybrid counts, plus OpenSSH's sntrup761 hybrid (not a NIST standard, but it does
  protect recorded traffic). Classical certificates valid past 2035 are flagged (NIST IR 8547's proposed cut-off).
- `cnsa2`: only pure ML-KEM-1024 passes (`MLKEM1024` for TLS, `mlkem1024-sha384` for SSH), as NSA's draft profiles
  specify ([TLS](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/),
  [SSH](https://datatracker.ietf.org/doc/draft-becker-cnsa2-ssh-profile/)). The P-384 hybrids raise a MEDIUM
  `kex-transitional` finding. Only AES-256 passes, and the certificate cut-off is 2033.

## Outputs

- Text on stdout, ending with one fix line per kind of finding.
- `-html`: one self-contained report file, with the fix under each finding. Use the browser's print dialog for a PDF.
- `-cbom`: a CycloneDX 1.6 cryptography bill of materials: protocols, algorithms with NIST quantum security levels,
  certificates, keys, and for files the path of each occurrence. Findings and fixes are component properties. Checked
  against the official 1.6 JSON schema.
- `-json`: the full results, the input for `pqready diff`.
- `-redact`: replaces hostnames, IP addresses, paths and your own certificates' names in every output with stable
  pseudonyms, so a report can be shared with a vendor. Set `PQREADY_REDACT_KEY` to keep the pseudonyms the same across
  scans. Certificate fingerprints are replaced and validity dates cut to the day, because either finds the certificate
  in public CT logs.

## Network behaviour

What your monitoring will see:

- Each TLS endpoint gets about 14 TCP connections: one modern handshake (plus a classical retry if it fails), one per
  post-quantum group, and nine legacy probes that end at the server's first reply. No application data is sent.
  STARTTLS endpoints repeat the protocol's greeting on each connection.
- Each SSH endpoint gets one connection, closed after the server's KEXINIT. No authentication is attempted.
- `-dry-run` lists the endpoints a command would scan and sends nothing.
- `-rate n` caps new connections at n per second across all targets. `-workers` (default 32) caps endpoints scanned
  at once.
- Nothing is sent anywhere except the targets. There is no telemetry and no update check.

## What it does not see

It cannot see the clients that connect to your servers, outbound connections from your applications, traffic behind
TLS termination (scan the origin too), VPNs and IPsec, source code, keys in HSMs, cloud KMS or secrets managers, the
inside of password-protected keystores, or firmware and code signing. Local mode reads config files line by line: it
does not follow `Include` or evaluate `Match` blocks. A clean result does not mean an organisation is quantum-safe.

For containers and source code, see [cbomkit-theia](https://github.com/cbomkit/cbomkit-theia) and
[sonar-cryptography](https://github.com/PQCA/sonar-cryptography).

## Development

```sh
go test ./...
```

The tests start local TLS, SSH and STARTTLS servers (hybrid, classical-only, legacy-only, a middlebox that drops
large ClientHellos, weak and long-lived certificates) and builds keystores and config files in a temp directory. It
needs no network. The tests also check that no private key material reaches any report, that every finding has a fix,
and that `-redact` leaves no hostname, IP, path or fingerprint behind. CI runs `gofmt`, `go vet` and the tests on
every push, then runs the binary end to end on stock Ubuntu, Windows and macOS: local mode over `/etc` with nginx,
Apache, HAProxy, sshd and a JDK installed, and scans of local and public servers.

[docs/VALIDATION.md](docs/VALIDATION.md) checks pqready's results against OpenSSL, OpenSSH and testssl.sh on public
servers: 123 of 134 checks agree, and none shows pqready to be wrong.

Bug reports and pull requests are welcome. Commit messages follow
[Conventional Commits](https://www.conventionalcommits.org/). To report a security issue, see [SECURITY.md](SECURITY.md).

## Licence

[Apache-2.0](LICENSE). pqready is built by Hopline; for help with a migration, write to contact@hopline.co.

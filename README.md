# pqready

Finds quantum-vulnerable cryptography on TLS and SSH endpoints. It is one static binary and runs fully offline:
it talks only to the hosts you list and sends nothing anywhere else.

## Use

```sh
go build                      # needs Go 1.27+
./pqready example.com mail.example.com:8443 ssh://bastion.example.com
./pqready -f targets.txt -policy cnsa2 -html report.html -cbom inventory.cdx.json
```

A target is `host`, `host:port`, `[ipv6]:port`, `ssh://host[:port]` or `https://host[:port]`. Plain targets are TLS
on 443; port 22 means SSH. A targets file holds one per line, and `#` starts a comment.
Scan only systems you own or are authorised to test.

```
mail.example.com:443  TLS 1.3 · X25519 · TLS_AES_128_GCM_SHA256
  post-quantum key exchange: none
  HIGH     kex-not-pq  Key exchange is classical (X25519). Traffic recorded today can be decrypted once a large quantum computer exists.
  LOW      classical-auth  Authenticates with a classical RSA-2048 certificate. Expected today; fix key exchange first, then plan ML-DSA certificates.

google.com:443  TLS 1.3 · X25519MLKEM768 · TLS_AES_128_GCM_SHA256
  post-quantum key exchange: X25519MLKEM768, MLKEM1024
  LOW      classical-auth  Authenticates with a classical ECDSA-P-256 certificate. Expected today; fix key exchange first, then plan ML-DSA certificates.
```

## What it checks

**TLS**

- Which post-quantum key exchanges the server accepts. It offers each of X25519MLKEM768, SecP256r1MLKEM768,
  SecP384r1MLKEM1024 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024)) and MLKEM1024 on its own.
- What a modern client negotiates, and whether the server picks a classical group when offered both.
- Whether a client offering ML-KEM can connect at all. Some middleboxes drop the larger ClientHello; if a
  classical-only client gets through, that is reported.
- The certificate chain: key and signature algorithms, weak keys, and classical certificates valid past the policy's
  cut-off. CA certificates are judged only when the chain does not verify against public roots (internal PKI),
  because a public CA's certificates follow that CA's migration, not yours.

**SSH**: the server's key exchange, host key and cipher lists, read from its first packet (KEXINIT). No login, no keys.

A probe that ends in a TLS alert counts as a clear "no". A timeout or reset is reported as `UNKNOWN`, never as a pass.

**Policies** (`-policy`):

- `nist` (default): any ML-KEM hybrid counts, plus OpenSSH's sntrup761 hybrid (not a NIST standard, but it does
  protect recorded traffic). Classical certificates valid past 2035 are flagged (NIST IR 8547's proposed cut-off).
- `cnsa2`: only ML-KEM-1024 counts, only AES-256 passes, and the cut-off is 2033.

## Outputs

- Text on stdout.
- `-html`: one self-contained report file. Use the browser's print dialog for a PDF.
- `-cbom`: a CycloneDX 1.6 cryptography bill of materials (protocols, algorithms with NIST quantum security levels,
  certificates, public keys). Checked against the official 1.6 JSON schema.

## What it does not see

The server side of the listed endpoints is all it sees. It cannot see outbound connections from your applications, the clients
that connect to these servers, traffic behind TLS termination, STARTTLS services, VPNs and IPsec, source code,
keystores, HSMs, or firmware and code signing. A clean result does not mean an organisation is quantum-safe.

It also does not audit legacy TLS (TLS 1.0/1.1, RSA key transport). Go's ClientHello looks modern, and some servers
(Google's, for one) offer legacy ciphers only to clients that look old, so a Go probe would miss them. Use
[testssl.sh](https://testssl.sh) for that. For containers, filesystems and source code, use
[cbomkit-theia](https://github.com/cbomkit/cbomkit-theia) and
[sonar-cryptography](https://github.com/PQCA/sonar-cryptography).

## Tests

`go test ./...` starts local TLS and SSH servers: hybrid, classical-only, TLS 1.2-only, a middlebox that drops large
ClientHellos, weak and long-lived certificates, and SSH with and without ML-KEM. No network access needed.

## Status

v0.1, private. Before publishing: add the licence (Apache-2.0 is the plan) and release binaries.

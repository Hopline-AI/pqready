# Validation

How do we know pqready is right? On 2026-12-04 we scanned ten public endpoints with pqready and checked every result
against OpenSSL, LibreSSL, OpenSSH and testssl.sh. Of 134 checks, 123 agree, 10 got no answer from either tool, and 1
disagrees because testssl.sh reads a dropped connection as "not offered". No check showed pqready to be wrong.

## Setup

- pqready scanned at 08:23 UTC. The reference checks ran from 08:23 to 08:28 UTC on the same machine (macOS, Darwin
  27.2, arm64).
- pqready 0.2.0, commit 10926f1, built with Go 1.27.4.
- OpenSSL 3.5.9 (Homebrew): versions, ML-KEM groups, RSA key transport, NULL and anonymous suites.
- LibreSSL 3.3.6 (macOS `/usr/bin/openssl`): 3DES and RC4, which this OpenSSL build lacks.
- testssl.sh 3.3dev, commit e830b68: EXPORT suites, which neither OpenSSL nor LibreSSL can offer.
- OpenSSH 10.5p1: SSH algorithm lists.

The endpoints cover hybrid and classical key exchange, servers that still accept TLS 1.0, SSH, and SMTP STARTTLS.

## Commands

```sh
go build -o pqready .
./pqready -rate 5 -json scan.json google.com cloudflare.com microsoft.com github.com amazon.com wikipedia.org \
  github.com:22 gitlab.com:22 smtp.gmail.com:587 smtp.office365.com:587
OPENSSL=/opt/homebrew/opt/openssl@3.5/bin/openssl TESTSSL=/path/to/testssl.sh/testssl.sh \
  scripts/validate.sh scan.json > results.md
```

[scripts/validate.sh](../scripts/validate.sh) reads the endpoints from `scan.json`, runs one reference command per
check and prints the tables below. Each command goes to the IP address pqready recorded, so both tools talk to the same
server.

| Check | pqready field | Reference command |
|---|---|---|
| Version, group and leaf key a default client gets | `Version`, `Group`, `Certs[0].Key` | `openssl s_client -connect IP:port -servername host` |
| Each post-quantum group alone | `PQGroups` | `openssl s_client ... -tls1_3 -groups X25519MLKEM768`, and the other three |
| TLS 1.0, 1.1, 1.2 | `Versions` | `openssl s_client ... -tls1 -cipher DEFAULT@SECLEVEL=0`, `-tls1_1`, `-tls1_2` |
| RSA key transport | `RSAKeyTransport` | `openssl s_client ... -no_tls1_3 -cipher kRSA@SECLEVEL=0` |
| 3DES, RC4 | `WeakCiphers` | LibreSSL `openssl s_client ... -no_tls1_3 -cipher 3DES`, `RC4` |
| NULL, anonymous | `WeakCiphers` | `openssl s_client ... -no_tls1_3 -cipher eNULL@SECLEVEL=0`, `aNULL@SECLEVEL=0` |
| EXPORT | `WeakCiphers` | `testssl.sh --ip IP -s host:port`, finding `cipherlist_EXPORT` |
| SSH key exchange, host key and client-to-server cipher lists | `Kex`, `HostKeys`, `Ciphers` | `ssh -F /dev/null -vvv -o BatchMode=yes -o PubkeyAuthentication=no git@IP exit`, the lines after `peer server KEXINIT proposal` |

STARTTLS endpoints add `-starttls smtp`, or `-t smtp` for testssl.sh. The SSH command offers no key and never logs in.
pqready drops the `ext-info-*` and `kex-strict-*` markers from SSH lists, so the script drops them from OpenSSH's too.

A reference handshake counts as **yes** if it completes, **no** if the server sends an alert or picks a version or suite
that was not offered, and **no answer** on EOF, reset or timeout. pqready follows the same rule and reports a no answer
as `unknown`.

The negotiated cipher suite is not compared. It follows the client's preference order: Go puts AES-128-GCM first,
OpenSSL AES-256-GCM.

A first pqready scan and script run at 08:19 UTC read the same values on every row. It had no EXPORT reference, because
the testssl.sh step came later, and its SSH comparison had a bug, described below.

## Results

Totals: 123 agree, 10 both no answer, 1 disagree.

### google.com:443, 172.217.26.46

| Check | pqready | Reference | Result |
|---|---|---|---|
| version, default client | TLS 1.3 | TLS 1.3 | agree |
| group, default client | X25519MLKEM768 | X25519MLKEM768 | agree |
| leaf certificate key | ECDSA-P-256 | ECDSA-P-256 | agree |
| X25519MLKEM768 alone | yes | yes | agree |
| SecP256r1MLKEM768 alone | no | no | agree |
| SecP384r1MLKEM1024 alone | no | no | agree |
| MLKEM1024 alone | yes | yes | agree |
| TLS 1.0 | yes | yes | agree |
| TLS 1.1 | yes | yes | agree |
| TLS 1.2 | yes | yes | agree |
| RSA key transport | yes | yes | agree |
| 3DES | yes | yes | agree |
| RC4 | no | no | agree |
| NULL | no | no | agree |
| EXPORT | no | no | agree |
| anonymous | no | no | agree |

### cloudflare.com:443, 104.16.132.229

| Check | pqready | Reference | Result |
|---|---|---|---|
| version, default client | TLS 1.3 | TLS 1.3 | agree |
| group, default client | X25519MLKEM768 | X25519MLKEM768 | agree |
| leaf certificate key | ECDSA-P-256 | ECDSA-P-256 | agree |
| X25519MLKEM768 alone | yes | yes | agree |
| SecP256r1MLKEM768 alone | no | no | agree |
| SecP384r1MLKEM1024 alone | no | no | agree |
| MLKEM1024 alone | no | no | agree |
| TLS 1.0 | yes | yes | agree |
| TLS 1.1 | yes | yes | agree |
| TLS 1.2 | yes | yes | agree |
| RSA key transport | yes | yes | agree |
| 3DES | no | no | agree |
| RC4 | no | no | agree |
| NULL | no | no | agree |
| EXPORT | no | no | agree |
| anonymous | no | no | agree |

### microsoft.com:443, 150.171.109.130

| Check | pqready | Reference | Result |
|---|---|---|---|
| version, default client | TLS 1.3 | TLS 1.3 | agree |
| group, default client | X25519MLKEM768 | X25519MLKEM768 | agree |
| leaf certificate key | RSA-2048 | RSA-2048 | agree |
| X25519MLKEM768 alone | yes | yes | agree |
| SecP256r1MLKEM768 alone | yes | yes | agree |
| SecP384r1MLKEM1024 alone | no | no | agree |
| MLKEM1024 alone | no | no | agree |
| TLS 1.0 | no | no | agree |
| TLS 1.1 | no | no | agree |
| TLS 1.2 | yes | yes | agree |
| RSA key transport | no | no | agree |
| 3DES | no | no | agree |
| RC4 | no | no | agree |
| NULL | no | no | agree |
| EXPORT | no | no | agree |
| anonymous | no | no | agree |

### github.com:443, 4.187.247.160

| Check | pqready | Reference | Result |
|---|---|---|---|
| version, default client | TLS 1.3 | TLS 1.3 | agree |
| group, default client | X25519 | X25519 | agree |
| leaf certificate key | ECDSA-P-256 | ECDSA-P-256 | agree |
| X25519MLKEM768 alone | no | no | agree |
| SecP256r1MLKEM768 alone | no | no | agree |
| SecP384r1MLKEM1024 alone | no | no | agree |
| MLKEM1024 alone | no | no | agree |
| TLS 1.0 | no | no | agree |
| TLS 1.1 | no | no | agree |
| TLS 1.2 | yes | yes | agree |
| RSA key transport | yes | yes | agree |
| 3DES | no | no | agree |
| RC4 | no | no | agree |
| NULL | no | no | agree |
| EXPORT | no | no | agree |
| anonymous | no | no | agree |

### amazon.com:443, 98.87.170.71

| Check | pqready | Reference | Result |
|---|---|---|---|
| version, default client | TLS 1.3 | TLS 1.3 | agree |
| group, default client | X25519 | X25519 | agree |
| leaf certificate key | RSA-2048 | RSA-2048 | agree |
| X25519MLKEM768 alone | no | no | agree |
| SecP256r1MLKEM768 alone | no | no | agree |
| SecP384r1MLKEM1024 alone | no | no | agree |
| MLKEM1024 alone | no | no | agree |
| TLS 1.0 | no | no | agree |
| TLS 1.1 | no | no | agree |
| TLS 1.2 | yes | yes | agree |
| RSA key transport | yes | yes | agree |
| 3DES | no | no | agree |
| RC4 | no | no | agree |
| NULL | no | no | agree |
| EXPORT | no | no | agree |
| anonymous | no | no | agree |

### wikipedia.org:443, 103.102.166.224

| Check | pqready | Reference | Result |
|---|---|---|---|
| version, default client | TLS 1.3 | TLS 1.3 | agree |
| group, default client | X25519 | X25519 | agree |
| leaf certificate key | ECDSA-P-256 | ECDSA-P-256 | agree |
| X25519MLKEM768 alone | no | no | agree |
| SecP256r1MLKEM768 alone | no | no | agree |
| SecP384r1MLKEM1024 alone | no | no | agree |
| MLKEM1024 alone | no | no | agree |
| TLS 1.0 | no | no | agree |
| TLS 1.1 | no | no | agree |
| TLS 1.2 | yes | yes | agree |
| RSA key transport | no | no | agree |
| 3DES | no | no | agree |
| RC4 | no | no | agree |
| NULL | no | no | agree |
| EXPORT | no | no | agree |
| anonymous | no | no | agree |

### github.com:22, 4.187.247.160

| Check | pqready | Reference | Result |
|---|---|---|---|
| KEX algorithms | mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256 | mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256 | agree |
| host key algorithms | ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-rsa | ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256,ssh-rsa | agree |
| ciphers ctos | chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr | chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr | agree |

### gitlab.com:22, 172.65.251.78

| Check | pqready | Reference | Result |
|---|---|---|---|
| KEX algorithms | mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1 | mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group14-sha256,diffie-hellman-group14-sha1 | agree |
| host key algorithms | ssh-dss,ecdsa-sha2-nistp256,ssh-ed25519,rsa-sha2-256,rsa-sha2-512,ssh-rsa | ssh-dss,ecdsa-sha2-nistp256,ssh-ed25519,rsa-sha2-256,rsa-sha2-512,ssh-rsa | agree |
| ciphers ctos | aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr | aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr | agree |

### smtp.gmail.com:587 (smtp STARTTLS), 192.178.158.108

| Check | pqready | Reference | Result |
|---|---|---|---|
| version, default client | TLS 1.3 | TLS 1.3 | agree |
| group, default client | X25519MLKEM768 | X25519MLKEM768 | agree |
| leaf certificate key | ECDSA-P-256 | ECDSA-P-256 | agree |
| X25519MLKEM768 alone | yes | yes | agree |
| SecP256r1MLKEM768 alone | no | no | agree |
| SecP384r1MLKEM1024 alone | no | no | agree |
| MLKEM1024 alone | yes | yes | agree |
| TLS 1.0 | yes | yes | agree |
| TLS 1.1 | yes | yes | agree |
| TLS 1.2 | yes | yes | agree |
| RSA key transport | yes | yes | agree |
| 3DES | no | no | agree |
| RC4 | no | no | agree |
| NULL | no | no | agree |
| EXPORT | no | no | agree |
| anonymous | no | no | agree |

### smtp.office365.com:587 (smtp STARTTLS), 40.99.32.18

| Check | pqready | Reference | Result |
|---|---|---|---|
| version, default client | TLS 1.3 | TLS 1.3 | agree |
| group, default client | CurveP384 | CurveP384 | agree |
| leaf certificate key | RSA-2048 | RSA-2048 | agree |
| X25519MLKEM768 alone | unknown | no answer | both: no answer |
| SecP256r1MLKEM768 alone | unknown | no answer | both: no answer |
| SecP384r1MLKEM1024 alone | unknown | no answer | both: no answer |
| MLKEM1024 alone | unknown | no answer | both: no answer |
| TLS 1.0 | unknown | no answer | both: no answer |
| TLS 1.1 | unknown | no answer | both: no answer |
| TLS 1.2 | yes | yes | agree |
| RSA key transport | yes | yes | agree |
| 3DES | unknown | no answer | both: no answer |
| RC4 | unknown | no answer | both: no answer |
| NULL | unknown | no answer | both: no answer |
| EXPORT | unknown | no | disagree |
| anonymous | unknown | no answer | both: no answer |

## Disagreements and limits

**smtp.office365.com, EXPORT: the one disagreement.** pqready says `unknown`; testssl.sh says "not offered". Office 365
closes the connection without a TLS alert whenever it rejects a ClientHello. OpenSSL and LibreSSL got no answer for
every rejected hello in the table above. The ones rerun by hand (X25519MLKEM768 alone, TLS 1.0, NULL, and X25519 alone,
a classical group) all ended in `unexpected eof while reading`. testssl.sh's `sub_cipherlists` reports any failed
handshake as "not offered", whether the server sent an alert or hung up. It said the same for NULL, anonymous and 3DES,
where OpenSSL and LibreSSL got no answer. pqready does not count a dropped connection as a no, by design. The reference
is the limitation, so pqready is unchanged.

**smtp.office365.com, 10 rows with no answer.** The same behaviour: both tools saw the server hang up on each
post-quantum group alone, TLS 1.0, TLS 1.1, 3DES, RC4, NULL and anonymous. These rows are not counted as agreement.
The endpoint's verdict still holds: a default client gets classical P-384 key exchange, which pqready reports as
`kex-not-pq`.

**SSH rows in the first run.** Four SSH rows disagreed in the first run of the script. `ssh -vvv` ends its debug lines
with `\r\n`, so the script compared `ssh-rsa\r` with `ssh-rsa`. The script now strips the `\r`. The lists themselves
were identical.

**Positive results not seen.** No endpoint here accepts RC4, NULL, EXPORT or anonymous suites, so those rows confirm
only a "no". The local test servers in `scan_test.go` cover a "yes" for TLS 1.0 and 1.1, RSA key transport and 3DES,
but not for these four.

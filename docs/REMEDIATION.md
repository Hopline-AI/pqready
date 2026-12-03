# Remediation by platform

The detail behind pqready's fix lines. Researched on 2026-12-04 from vendor documentation, release notes, source code,
RFCs and JEPs. Rows marked **checked** were confirmed against the linked source a second time; the rest come from one
research pass. Vendors change defaults often, so confirm against the source before relying on a row.

## Standards

- **Hybrid TLS groups** X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024:
  [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024) (Aug 2026). SSH hybrids: RFC 10042 (Informational). Pure ML-KEM
  in TLS (draft-ietf-tls-mlkem) and ML-DSA in TLS 1.3 (draft-ietf-tls-mldsa) are still drafts.
- **CNSA 2.0**, **checked**: NSA's draft profiles require pure ML-KEM-1024, offered first and alone. TLS: `MLKEM1024`
  (0x0202), [draft-becker-cnsa2-tls-profile-06](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-06.txt).
  SSH: `mlkem1024-sha384`, [draft-becker-cnsa2-ssh-profile-07](https://www.ietf.org/archive/id/draft-becker-cnsa2-ssh-profile-07.txt).
  The P-384 hybrids are not listed, which is why pqready's `cnsa2` policy calls them transitional.
- **ML-DSA certificates**: RFC 9881 defines ML-DSA in X.509. Publicly trusted ML-DSA certificates are not allowed yet:
  CA/Browser Forum ballot SC106 was in pre-discussion in August 2026
  ([minutes](https://cabforum.org/2026/08/27/2026-08-27-minutes-of-the-server-certificate-working-group/)). Chrome
  plans Merkle Tree Certificates instead of post-quantum X.509 for the public web
  ([Google](https://blog.google/security/cultivating-a-robust-and-efficient-quantum-safe-https/)). Use ML-DSA on private
  PKI only for now.

## TLS libraries

| Platform | Hybrid key exchange | On by default? | ML-KEM-1024 | Setting | Source |
|---|---|---|---|---|---|
| OpenSSL | 3.5.0 (LTS) | Yes, **checked**: clients send X25519MLKEM768 and X25519 key shares | SecP384r1MLKEM1024 and MLKEM1024 supported, not in the default list | `Groups` (SSL_CONF) | [3.5 notes](https://openssl-library.org/news/openssl-3.5-notes/), [SSL_CTX_set1_curves](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) |
| Go crypto/tls | 1.24 | Yes when `CurvePreferences` is nil, **checked** | P-256 and P-384 hybrids on by default from 1.26, **checked**; MLKEM1024 supported from 1.27, **checked** | `Config.CurvePreferences` (order ignored since 1.24) | [1.24](https://go.dev/doc/go1.24), [1.26](https://go.dev/doc/go1.26), [1.27](https://go.dev/doc/go1.27) |
| Java JSSE | JDK 27, JEP 527, **checked** | Yes, X25519MLKEM768 first | SecP384r1MLKEM1024 supported, off by default | `jdk.tls.namedGroups` | [JEP 527](https://openjdk.org/jeps/527) |
| BoringSSL | main | Yes | MLKEM1024 supported, not default | `SSL_CTX_set1_group_ids` | [ssl_key_share.cc](https://boringssl.googlesource.com/boringssl/+/refs/heads/main/ssl/ssl_key_share.cc) |
| LibreSSL | 4.3.0 | Yes (research pass; not confirmed on the releases page) | None seen | | [releases](https://www.libressl.org/releases.html) |
| wolfSSL | 5.8.0 | ML-KEM built by default from 5.9.1 | `WOLFSSL_SECP384R1MLKEM1024`, `WOLFSSL_ML_KEM_1024` | | [ChangeLog](https://github.com/wolfSSL/wolfssl/blob/master/ChangeLog.md) |
| rustls | 0.23.22 | Preferred from 0.23.27, with the aws-lc-rs provider only | From 0.23.37 | `CryptoProvider::kx_groups` | [releases](https://github.com/rustls/rustls/releases) |
| .NET | Follows the OS | Windows: off (Schannel). Linux: on with OpenSSL 3.5 | As the OS | | [SslStream](https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-best-practices) |

## Windows (Schannel, IIS, Kestrel)

**Checked**: hybrid groups shipped for Windows Server 2025 in KB5099536 (OS Build 26100.33158, 14 July 2026), and they
are off by default: "you must enable it". Windows 11 24H2/25H2 got them in KB5089573, 26H1 in KB5095091. Enable with
`Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0` or the Group Policy "ECC Curve Order". The exact casing of the
curve name is unconfirmed. [FAQ](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389),
[supported groups](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later).

## Servers and proxies

| Platform | Version | On by default? | Setting | Source |
|---|---|---|---|---|
| nginx | Any build on OpenSSL 3.5+ (Debian 13, RHEL 10.1, Ubuntu 26.04; not Ubuntu 22.04/24.04 or Debian 12, which ship 3.0) | Yes: `ssl_ecdh_curve auto` uses OpenSSL's list | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` | [ssl module](https://nginx.org/en/docs/http/ngx_http_ssl_module.html) |
| Apache httpd | 2.4 on OpenSSL 3.5 | Yes, unless the certificate file holds an `EC PARAMETERS` block, which pins that one classical curve | `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:P-256` | [mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html), [ssl_engine_init.c](https://github.com/apache/httpd/blob/2.4.x/modules/ssl/ssl_engine_init.c) |
| HAProxy | Enterprise 3.2+, Community 3.3+ with AWS-LC or OpenSSL 3.5 | Unknown | `ssl-default-bind-curves X25519MLKEM768:X25519:P-256` | [HAProxy](https://www.haproxy.com/blog/how-to-enable-post-quantum-cryptography-and-tls-termination-with-haproxy) |
| Envoy | 1.40.0 | Yes from 1.40, upstream and downstream, **checked**. Off with `envoy.reloadable_features.pqc_default_ecdh_curves=false` | `ecdh_curves: [X25519MLKEM768, X25519, P-256]` | [1.40.0 changelog](https://github.com/envoyproxy/envoy/blob/main/changelogs/1.40.0.yaml) |
| Caddy | 2.10.0 | Yes, **checked** | `curves x25519mlkem768 x25519` | [v2.10.0](https://github.com/caddyserver/caddy/releases/tag/v2.10.0) |
| Traefik | 3.5.0 accepts the name | Yes when `curvePreferences` is unset (Go's default) | `curvePreferences: [X25519MLKEM768, X25519]` | [v3.5.0](https://github.com/traefik/traefik/releases/tag/v3.5.0) |
| Tomcat | 11.0.12, 10.1.47, 9.0.110 | Follows OpenSSL 3.5 or JDK 27 | `<SSLHostConfig groups="X25519MLKEM768:X25519">` | [changelog](https://tomcat.apache.org/tomcat-11.0-doc/changelog.html) |

**Group order.** OpenSSL with server preference uses the server's order, so `X25519:X25519MLKEM768` picks X25519 and
pqready reports `kex-prefers-classical`. Go ignores the order and always prefers the hybrid.

## Appliances

All off by default; each needs TLS 1.3 and an explicit setting.

| Platform | Version | Setting | Source |
|---|---|---|---|
| F5 BIG-IP | 17.5.1 for X25519MLKEM768 (sources disagree on 17.5.0); v21.1 adds the P-256/P-384 hybrids | DH groups in a cipher rule | [DevCentral](https://community.f5.com/kb/technicalarticles/future-proofing-your-network-enabling-quantum-ciphers-on-f5-big-ip-tmos-17-5-1/342586) |
| Citrix NetScaler | 14.1-51.72 (third-party source) | `bind ssl profile <p> -eccCurveName X25519_MLKEM768` | [docs](https://docs.netscaler.com/en-us/citrix-adc/current-release/ssl/hybrid-pqc.html) |
| FortiGate | 7.6.5 (agentless VPN, flow-mode inspection), 8.0.0 (proxy mode) | `set tls-groups X25519-MLKEM768 ...` | [7.6.5](https://docs.fortinet.com/document/fortigate/7.6.0/new-features/43632/post-quantum-cryptography-for-agentless-vpn-7-6-5) |
| Palo Alto PAN-OS | 12.1.2+ (SSL/TLS service profile) | PQC tab of the service profile | [docs](https://docs.paloaltonetworks.com/ngfw/administration/certificate-management/configure-ssl-tls-service-profile) |

No post-quantum support found for FortiADC or Azure Application Gateway.

## Clouds and CDNs

| Platform | Status | On by default? | Source |
|---|---|---|---|
| Cloudflare | Visitors since 2022; origins with automatic key exchange | Yes | [docs](https://developers.cloudflare.com/ssl/post-quantum-cryptography/) |
| Akamai | Client to edge GA Aug 2026, edge to origin GA Jun 2026 | Client side yes (Enhanced TLS); origin side opt-in | [Akamai](https://www.akamai.com/blog/security/2026/aug/future-proofing-internet-akamai-achieves-end-to-end-pqc) |
| AWS ALB/NLB | `*-PQ-2025-09` policies; ALB CNSA2 policies add MLKEM1024 | Console yes (`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`); CLI, CloudFormation and CDK still default to `ELBSecurityPolicy-2016-08` | [ALB policies](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html) |
| AWS CloudFront | X25519MLKEM768, SecP256r1MLKEM768 in all policies | Yes, TLS 1.3 | [docs](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html) |
| AWS API Gateway | `*_PQ_2025_09` policies | No | [docs](https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html) |
| Azure Front Door | Standard policy has the X25519 and P-256 hybrids | Yes | [docs](https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy) |
| Google Cloud LB | X25519MLKEM768 | Yes since Oct 2026 (`DEFERRED` delays to Oct 2027) | [docs](https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls) |

A CDN in front of a server fixes only the visitor side. Scan the origin as well.

## SSH

| Implementation | Post-quantum key exchange | ML-KEM-1024 | Source |
|---|---|---|---|
| OpenSSH | sntrup761x25519 by default from 9.0; mlkem768x25519-sha256 from 9.9, default from 10.0 ("now used by default for key agreement", **checked**) | None upstream as of 10.6p2 | [release notes](https://www.openssh.com/releasenotes.html), [pq.html](https://www.openssh.com/pq.html) |
| RHEL 10.2 OpenSSH 9.9p1 | Adds mlkem768nistp256-sha256 and mlkem1024nistp384-sha384 | The hybrid only | [Red Hat](https://access.redhat.com/kb/7119430) |
| AWS Transfer Family | mlkem1024nistp384-sha384 in the 2025-03 policies | The hybrid only | [docs](https://docs.aws.amazon.com/transfer/latest/userguide/security-policies.html) |
| Dropbear | 2025.87: sntrup761x25519-sha512, mlkem768x25519-sha256 | No | [CHANGES](https://github.com/mkj/dropbear/blob/master/CHANGES) |
| Win32-OpenSSH | 10.0.0.0p2-Preview adds mlkem768x25519-sha256 and sntrup761x25519-sha512 | No | [releases](https://github.com/PowerShell/Win32-OpenSSH/releases) |

No SSH implementation offers CNSA 2.0's `mlkem1024-sha384` yet, so a `cnsa2` scan of SSH needs a recorded exception.

## Middleboxes that drop the larger ClientHello

A hybrid key share adds about 1.2 KB, so the ClientHello spans two TCP packets. Devices that read it in a single
`read()` drop or reset the connection. [tldr.fail](https://tldr.fail/) explains the bug and lists affected vendors. The
fix is firmware that reassembles the ClientHello, not turning post-quantum key exchange off in clients.

## Not confirmed

NetScaler's first build with PQ, F5's 17.5.0 vs 17.5.1, HAProxy's default with no curves set, the first Envoy release
that accepts `X25519MLKEM768` when configured, Traefik's first release with SecP384r1MLKEM1024, LibreSSL's ML-KEM
version and any ML-KEM-1024 group, whether RHEL's DEFAULT crypto policy turns the hybrids on, PQ support in Windows'
in-box OpenSSH, and any ML-KEM-1024 at Cloudflare's edge or on CloudFront.

# pqc: post-quantum TLS audit and hardening

Tools to check what your web servers accept for TLS, and to harden them for the
move to post-quantum cryptography (PQC):

- **`tools/tls_audit.py`**: a single-file TLS scanner. It reports which protocols,
  cipher suites and key-exchange groups (including ML-KEM) a server accepts, then
  grades the result against a hardening profile. Pure Python standard library, so
  it runs anywhere Python 3.9+ runs, including Windows, with no OpenSSL binary needed.
- **`apache-tls-hardening.yml`, `nginx-tls-hardening.yml`**: Ansible playbooks that
  apply a hardened, PQ-ready TLS config to Apache httpd or nginx, roll back
  automatically if anything goes wrong, and then audit the result with the scanner.
- **`windows/`**: the same policy for IIS and SChannel on Windows Server 2019-2025,
  as a PowerShell script for one server and a Group Policy builder for many.

## Why

In December 2026 the NSA advised owners and operators of National Security Systems
to move to post-quantum cryptography immediately
([press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)).
The companion advisory is *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956).
Reporting on it gives end of 2030 as the target for retiring RSA, Diffie-Hellman,
ECDH and ECDSA.

For TLS, the most urgent part is **key exchange**. Traffic recorded today can be
decrypted later once classical key exchange is broken ("harvest now, decrypt
later"). Hybrid ML-KEM groups such as `X25519MLKEM768` fix that now. Current
browsers already offer them, and OpenSSL 3.5 and later supports them, so turning
them on for a public site costs nothing in compatibility.

## Contents

```
pqc/
├── tools/tls_audit.py                    # the scanner
├── apache-tls-hardening.yml              # playbook for Apache httpd
├── nginx-tls-hardening.yml               # playbook for nginx
├── vars/                                 # shared settings, profiles, per-OS paths
├── tasks/                                # shared platform, validation and audit tasks
├── templates/                            # Apache and nginx config templates
├── inventory/example.yml                 # example Ansible inventory
├── examples/targets.csv                  # example scanner input
├── compose.yaml, lab/                    # local lab: 4 web servers + Ansible (docker or podman)
├── windows/                              # IIS / SChannel: PowerShell script, GPO builder, Pester tests
├── tests/                                # podman integration tests
└── LICENSE                               # Apache-2.0
```

## tls_audit.py

### Quick start

```sh
python3 tools/tls_audit.py https://example.com
python3 tools/tls_audit.py example.com:8443 --profile compat
python3 tools/tls_audit.py examples/targets.csv --csv-out results.csv
```

On Windows use `py tools\tls_audit.py ...`. Nothing to install.

Example output:

```
example.com:443  [hardened]  PASS
  Protocols    TLSv1.3
  Default      TLSv1.3 TLS_AES_256_GCM_SHA384 X25519MLKEM768 (PQ)
  TLSv1.3      TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256
  Groups       secp256r1 secp384r1 x25519 SecP256r1MLKEM768* X25519MLKEM768* SecP384r1MLKEM1024*   (* = post-quantum)
  Certificate  EC P-384, ecdsa-with-SHA384, CN=example.com, expires 2027-03-04 (89d), verify: ok
```

A failing target lists each problem: `x` lines are policy violations and `!` lines
are warnings. TLS 1.2 and older ciphers are labelled `CBC`, `SHA1/MD5-MAC`,
`no-PFS`, `broken` or `no-auth/no-enc`.

### Targets

Positional arguments can be any mix of:

| Form | Example |
|---|---|
| URL | `https://example.com`, `https://example.com:8443/path` (`ldaps`, `imaps`, `smtps` and `pop3s` get their default ports) |
| host, host:port | `example.com`, `example.com:8443`, `[2001:db8::1]:443`, `203.0.113.10` |
| CSV file | `targets.csv` |

CSV files either have a header row naming any of these columns: `target` (or `url`
or `host`), `port`, `sni`, `connect`, `profile`. Or they have no header and each row
is `target[,sni[,connect]]`. Blank lines and lines starting with `#` are skipped.
See [`examples/targets.csv`](examples/targets.csv).

- `sni`: the server name to send. Defaults to the target hostname, or to none for IP addresses.
- `connect`: the address to connect to instead of resolving the target. Use it to
  test an **origin server behind a CDN** while still sending the real hostname.
- `profile`: a per-row profile that overrides `--profile`.

### Options

| Option | |
|---|---|
| `-p, --profile {hardened,compat,cnsa2}` | policy to grade against (default `hardened`) |
| `--sni NAME`, `--connect ADDR` | the same as the CSV columns, for a single target |
| `--json` | print JSON instead of the text report |
| `--json-out FILE`, `--csv-out FILE` | also write full JSON, or a one-line-per-target CSV summary |
| `--timeout SECS` | per-connection timeout (default 8) |
| `-w, --workers N` | parallel probes per target (default 8) |
| `-P, --parallel N` | targets scanned at once (default 4) |
| `--show-profile` | print the selected profile's rules as JSON and exit |
| `--no-color` | disable ANSI colour |

Exit status: `0` all targets pass, `1` at least one failed its profile, `2` at least
one was unreachable. That makes it usable as a CI or monitoring check.

### Profiles

| | `compat` | `hardened` (default) | `cnsa2` |
|---|---|---|---|
| For | public sites that must support old clients | public web servers | National Security Systems / internal |
| Protocols | TLS 1.2, 1.3 | TLS 1.3 | TLS 1.3 |
| TLS 1.3 suites | AES-256-GCM, ChaCha20, AES-128-GCM | AES-256-GCM, ChaCha20, AES-128-GCM | AES-256-GCM only |
| TLS 1.2 ciphers | ECDHE + AES-GCM / ChaCha20 only | none | none |
| Key exchange allowed | hybrid ML-KEM, ML-KEM-1024, x25519, P-256, P-384 | same as `compat` | ML-KEM-1024 only |
| Key exchange required | at least one PQ group, chosen for a browser-like client | same as `compat` | ML-KEM-1024 |
| Certificate | EC ≥ 256, RSA ≥ 2048, Ed25519, ML-DSA (warnings only) | EC ≥ 256, RSA ≥ 3072, Ed25519, ML-DSA (warnings only) | ML-DSA-87 (enforced) |

`cnsa2` follows the draft CNSA 2.0 TLS profile
([draft-becker-cnsa2-tls-profile](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/)).
Mainstream browsers **cannot** connect to a server configured that way. They don't
offer pure ML-KEM-1024, and public CAs don't issue ML-DSA certificates yet.

`TLS_AES_128_GCM_SHA256` is allowed in `hardened` on purpose. RFC 8446 makes it
mandatory to implement, and AES-128 meets NIST's lowest PQC security category.
Requiring AES-256 only is a CNSA 2.0 rule.

### How it works

Each probe is a hand-built ClientHello that offers just the thing being tested. The
scanner reads the server's ServerHello, HelloRetryRequest or alert, and never
completes a handshake.

- **Protocols**: one hello per version, SSLv3 to TLS 1.3.
- **TLS ≤ 1.2 ciphers**: offer every known suite, record the one the server picks,
  remove it, and repeat. It also detects whether the server or the client's order wins.
- **TLS 1.3 suites and groups**: offer one at a time with an **empty key_share**.
  A server that supports the group answers with a HelloRetryRequest naming it. So
  ML-KEM support is detected without doing any PQ crypto on the client.
- **Default group**: offer groups in a browser's order (`X25519MLKEM768, x25519, P-256, P-384`)
  and see which one the server picks.
- **Certificate**: fetched with Python's `ssl` module and parsed from DER.

### Limitations

- It's a focused scanner, not a full TLS assessment. It does not check HSTS, OCSP,
  chain completeness, renegotiation, or known vulnerabilities such as Heartbleed or
  ROBOT. Use [testssl.sh](https://testssl.sh/) or [sslyze](https://github.com/nabla-c0d3/sslyze) for those.
- It doesn't test SSLv2. It only detects cipher suites in its built-in table
  (everything OpenSSL knows, plus legacy RC4, DES, 3DES and export suites).
- The certificate is fetched with your local Python's TLS stack. A server that only
  speaks algorithms that stack lacks (for example an ML-DSA-only server) is still
  probed fully, but its certificate details will be missing.
- Each target takes about 50 to 150 connections. **Only scan systems you are authorised to test.**

## Hardening playbooks (Apache and nginx)

Two Ansible playbooks apply the same TLS policy to Debian/Ubuntu and Enterprise
Linux (RHEL, AlmaLinux, Rocky) servers, then audit every site with `tls_audit.py`
from the control node. The OS family is detected per host, so one inventory group can
mix both:

| Playbook | Group | Debian / Ubuntu | Enterprise Linux |
|---|---|---|---|
| `apache-tls-hardening.yml` | `apache` | writes `/etc/apache2/conf-available/tls-hardening.conf`, enabled with `a2enconf` | writes `/etc/httpd/conf.d/tls-hardening.conf`, and comments out `SSLCipherSuite` / `SSLHonorCipherOrder` in mod_ssl's `ssl.conf` (they're set inside its default vhost, so they'd win) |
| `nginx-tls-hardening.yml` | `nginx` | writes `/etc/nginx/conf.d/tls-hardening.conf`, and comments out the `ssl_*` lines in `nginx.conf` that would otherwise be duplicates | writes `/etc/nginx/conf.d/tls-hardening.conf` |

Requirements on the server: systemd, **OpenSSL 3.5 or later**, and Apache 2.4.36+ or
nginx 1.19.4+. Tested on Ubuntu 26.04, AlmaLinux 9 and AlmaLinux 10 (EL 9.6+ and
EL 10 ship OpenSSL 3.5). On the control node: ansible-core and Python 3.9+.

On Enterprise Linux the explicit settings take precedence over the system-wide
crypto policy for Apache and nginx; other services keep following
`update-crypto-policies`.

```sh
cp inventory/example.yml inventory/prod.yml   # then edit
ansible-playbook -i inventory/prod.yml apache-tls-hardening.yml -K
ansible-playbook -i inventory/prod.yml nginx-tls-hardening.yml -K
```

With the default `hardened` profile, Apache gets:

```apache
<IfModule ssl_module>
    SSLProtocol -all +TLSv1.3
    SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256
    SSLOpenSSLConfCmd Groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:secp256r1:secp384r1
    SSLHonorCipherOrder on
    SSLSessionTickets off
</IfModule>
```

and nginx gets:

```nginx
ssl_protocols TLSv1.3;
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256;
ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:secp256r1:secp384r1;
ssl_prefer_server_ciphers on;
ssl_session_tickets off;
```

The settings apply server-wide. A vhost or server block that sets its own TLS
directives overrides them, and certbot's `options-ssl-apache.conf` and
`options-ssl-nginx.conf` do exactly that. The playbooks list any such files they
find. Remove the directives from those files, or the audit will fail for those sites.

### Safety

- **Before any change**, every protocol, cipher suite, cipher and group name is
  checked against the server's own OpenSSL. This matters because Apache's
  `configtest` accepts an unknown `SSLOpenSSLConfCmd Groups` name, and then
  Apache **dies on reload**.
- **After the reload**, the playbook checks that the service is still running. If the
  config test, the reload or that check fails, the previous files are restored (or
  the new one removed), the service is restarted, and the play fails.
- Re-running the playbook with no setting changes changes nothing and doesn't reload.

`--skip-tags validate` skips the name checks. The test suite uses it to exercise the
rollback.

### Variables

Set them in inventory (group or host vars) or with `-e`. All are optional and apply
to both playbooks.

| Variable | Default | |
|---|---|---|
| `tls_hosts` | `apache` / `nginx` | inventory group or pattern to run against (`-e` only) |
| `tls_profile` | `hardened` | `hardened` (TLS 1.3 only) or `compat` (adds TLS 1.2 with AEAD ciphers) |
| `tls_protocols` | from profile | e.g. `[TLSv1.2, TLSv1.3]` |
| `tls13_ciphersuites` | AES-256-GCM, ChaCha20, AES-128-GCM | in server preference order |
| `tls12_ciphers` | from profile | OpenSSL names, used only if TLS 1.2 is enabled |
| `tls_groups` | `X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, secp256r1, secp384r1` | key-exchange groups in preference order |
| `tls_verify` | `true` | audit the sites after applying |
| `tls_verify_sites` | `[inventory_hostname]` | hostnames (optionally `:port`) to audit on this server |
| `tls_verify_connect` | `ansible_host` | address the audit connects to |

### Tests

`tests/run.sh` builds Ubuntu 26.04 and AlmaLinux 10 + systemd containers with
Apache and nginx, runs the playbooks against them, and checks each result with
`tls_audit.py`. It covers both profiles, idempotence, validation, and rollback on a
fresh server and on an already-hardened one. It needs podman (rootless is fine),
ansible-core and Python 3:

```sh
tests/run.sh                         # 72 checks; containers are removed afterwards
tests/run.sh el-apache el-nginx      # only some targets
EL_IMAGE=docker.io/library/almalinux:9 tests/run.sh el-apache el-nginx
KEEP=1 tests/run.sh                  # leave them running on 127.0.0.1:9443-9446
```

## Local lab (docker or podman)

`compose.yaml` starts four throwaway web servers (Ubuntu and AlmaLinux, each with
Apache and nginx, self-signed certificates, stock TLS config) and an Ansible control
node that reaches them over SSH, like real servers. It works with `docker compose`
and `podman compose`, so nothing but a container engine is needed, on Linux, macOS
or Windows:

```sh
docker compose up -d --build
docker compose exec control python3 tools/tls_audit.py ubuntu-apache el-apache ubuntu-nginx el-nginx
docker compose exec control ansible-playbook -i lab/inventory.yml apache-tls-hardening.yml
docker compose exec control ansible-playbook -i lab/inventory.yml nginx-tls-hardening.yml
docker compose exec control python3 tools/tls_audit.py ubuntu-apache el-apache ubuntu-nginx el-nginx
docker compose down -v
```

The repository is mounted into the control node, so edits to the playbooks take
effect immediately. The sites are also published on `127.0.0.1:8443`-`8446` for
running the scanner from the host. Other base images: set `EL_IMAGE` (for example
`docker.io/library/almalinux:9` or `quay.io/rockylinux/rockylinux:10`) or
`DEBIAN_IMAGE` (for example `docker.io/library/debian:13`).

The web server containers run systemd and are privileged. Keep the lab on a
workstation, not on a shared host.

## Windows Server and IIS

IIS doesn't have its own TLS settings: it uses SChannel, the Windows TLS stack,
whose protocols, cipher suites and key-exchange groups are set machine-wide in the
registry. `windows/` sets them to the same policy as the Linux playbooks:

| Script | For |
|---|---|
| `windows/Set-PqcTls.ps1` | one server, run locally (elevated) |
| `windows/New-PqcTlsGpo.ps1` | domain-joined servers: builds a GPO with the same settings |

What each Windows Server version gets:

| | Server 2019 | Server 2022 | Server 2025 |
|---|---|---|---|
| `hardened` (default) | not possible (no TLS 1.3) | TLS 1.3 only | TLS 1.3 only |
| `compat` | TLS 1.2 | TLS 1.2 + 1.3 | TLS 1.2 + 1.3 |
| Hybrid ML-KEM groups first | no | no | yes, with the July 14, 2026 update ([KB5099536](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389)) or later |

Both profiles turn off SSL 2/3 and TLS 1.0/1.1 on the server side and allow
forward-secret AEAD suites only (`TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`
and the ECDHE-ECDSA/RSA AES-GCM suites). The group order is `x25519_mlkem768`,
`secp256r1_mlkem768`, `secp384r1_mlkem1024`, `curve25519`, `NistP256`, `NistP384`.
Windows ships the ML-KEM groups turned off; this turns them on
([Microsoft: TLS supported groups](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later)).
Only TLS 1.3 can use them.

### One server

```powershell
.\windows\Set-PqcTls.ps1 -WhatIf                 # show what would change
.\windows\Set-PqcTls.ps1                         # apply 'hardened', then restart
.\windows\Set-PqcTls.ps1 -TlsProfile compat -Restart
.\windows\Set-PqcTls.ps1 -Restore C:\ProgramData\pqc\tls-backup-<timestamp>.json
```

SChannel settings apply to **everything** on the server that accepts TLS, not just
IIS: RDP, WinRM over HTTPS, SQL Server, AD FS, LDAPS, Exchange. Before changing
anything the script:

- looks for those services. With `hardened` (server-side TLS 1.2 off) it **stops**
  if any is running, unless you pass `-Force` after checking that their clients
  can do TLS 1.3. `compat` keeps TLS 1.2 and is the safe first step.
- warns if a GPO already sets the cipher suite or curve order, because that
  overrides local settings.
- warns about IIS bindings with "Disable TLS 1.3 over TCP" set, which get no TLS 1.3
  and so no post-quantum key exchange.
- saves the current value of everything it will change to a JSON file in
  `C:\ProgramData\pqc\`. `-Restore` puts those values back, and removes the ones
  that didn't exist before.

The changes take effect after a restart (`-Restart` does it if anything changed).
The TLS 1.2 cipher suites stay in the list even with `hardened`, because the list
also covers the server's own outbound connections. Protocols are changed for the
server side only.

Then check every site from another machine with `tls_audit.py`, as for Linux.

### Many servers (Group Policy)

```powershell
# On a machine with RSAT Group Policy Management Tools:
.\windows\New-PqcTlsGpo.ps1 -OSVersion 2025 -WhatIf
.\windows\New-PqcTlsGpo.ps1 -OSVersion 2025                 # "PQC TLS - Windows Server 2025 (hardened)"
.\windows\New-PqcTlsGpo.ps1 -OSVersion 2022 -TlsProfile compat
```

The settings differ by Windows version, so make one GPO per version. Each is
created **unlinked**, and the script prints a WMI filter that limits it to its
version (for example `SELECT * FROM Win32_OperatingSystem WHERE BuildNumber =
"26100" AND ProductType <> "1"`). Add the filter in GPMC and test on one server
(`gpupdate /force`, restart, `tls_audit.py`) before linking it more widely, or link
it with `-LinkTarget <OU DN>`. Use `-NoPq` for 2025 servers without the July 2026
update. Running the script again updates the GPO.

The cipher suite and curve order use the standard *SSL Configuration Settings*
policies. The protocol on/off values have no policy setting, so they're written as
registry values under `SCHANNEL\Protocols`. Unlike policies, those stay on a server
if the GPO is unlinked; to undo them, use `Set-PqcTls.ps1 -Restore` or a GPO that
sets the values you want. The script doesn't check for conflicting services across
the targeted servers, so run `Set-PqcTls.ps1 -WhatIf` on a representative few first.

### Tests

The Pester tests fake the registry, services and Group Policy cmdlets, so they run
on any OS. They check the script logic, not SChannel itself, so validate on a real
server before relying on it.

```sh
windows/tests/run.sh                         # in a PowerShell container (podman or docker)
pwsh windows/tests/Invoke-Tests.ps1          # with a local pwsh, on Windows, Linux or macOS
```

The `windows` GitHub Actions workflow also runs them on a Windows Server runner
under both Windows PowerShell 5.1 and PowerShell 7, plus a `-WhatIf` run against the
runner's real registry.

## Sites behind a CDN

If a site is proxied by a CDN, visitors negotiate TLS with the **CDN**, not your
server. Hardening the origin doesn't change what the public sees. Audit both:

```sh
python3 tools/tls_audit.py https://example.com                            # what visitors get
python3 tools/tls_audit.py https://example.com --connect 203.0.113.10     # your origin
```

CDNs usually let you set a minimum TLS version but not the TLS 1.3 cipher suites or
key-exchange groups. Cloudflare, for example, also accepts `TLS_AES_128_GCM_SHA256`,
`secp521r1` and the pre-standard `X25519Kyber768Draft00` group. So a proxied site
may not pass `hardened` even when its origin does.

## Certificates

The key-exchange change gives you PQ protection for confidentiality today.
Post-quantum *authentication* (ML-DSA certificates) isn't available from public CAs
yet. Until it is, use ECDSA P-256 or P-384 certificates, or RSA of at least 3072
bits. With certbot:

```sh
certbot certonly --key-type ecdsa --elliptic-curve secp384r1 --cert-name <name> -d <domain> ...
```

## References

- NSA press release, 2 Dec 2026: [NSA Advises Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
- [draft-becker-cnsa2-tls-profile](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/): CNSA 2.0 profile for TLS
- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446): TLS 1.3
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final): ML-KEM
- [Mozilla SSL Configuration Generator](https://ssl-config.mozilla.org/)

## License

[Apache License 2.0](LICENSE)

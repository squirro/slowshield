# Security model

## What SlowShield protects against

| Threat | Control |
|---|---|
| Freshly published malicious release (account takeover, typosquat, dependency confusion bait) | release-age delay; known-malware blocklist |
| Known malicious package or version | OSV + GitHub malware feeds, `451` everywhere, never bypassed by fail-open |
| Lockfile / direct-URL installs skipping the index | downloads are gated by the same policy (`403`); unknown files are `404` |
| Registry, CDN or MITM serving altered bytes | sha256 / blake2b-256 / sha512 / sha1 verification against the registry's digests, plus trust-on-first-use fingerprints; the final chunk is withheld until verification passes |
| Cache poisoning | content-addressed cache written only after verification; npm tarball URLs from config, never from request headers; `Vary: Accept` |
| SSRF / open proxy | upstream hosts fixed by configuration; redirects followed only within them; npm pass-through limited to an allow-list |
| Path traversal | strict regexes on raw paths, percent-encoded `..`/`/`/NUL rejected |
| Decompression bombs / huge documents | size caps on decompressed metadata (50 MB PyPI, 200 MB npm) and OSV archives |
| Stored XSS via feed text | Jinja2 autoescaping everywhere, `https://`-only links, strict CSP without `unsafe-inline`/`unsafe-eval` |
| CSV formula injection in exports | cells starting with `= + - @` are neutralised |

Not in scope: vulnerabilities (CVEs) in non-malicious packages, license compliance, and malicious code that
stays undetected for longer than your delay.

## Hardening of the deployment

* **Images**: Amazon Linux 2023 only (builder stages too); runtime is `FROM scratch` with an AL2023 RPM
  rootfs: no shell, no package manager, RPM database kept so scanners (Aikido, Trivy, Grype) can inventory
  it. Base images pinned by digest; Python dependencies locked with hashes. Caddy is built from source for now (no
  Caddy release carries Go's October 2026 HTTP/2 fixes yet): Go toolchain from go.dev pinned by SHA-256, modules
  locked in `containers/caddy/build/go.sum` and checked against Go's checksum database, upstream's build flags;
  before a bump, the Caddy source is checked against Caddy's cosign-signed release source. Caddy's PKI module
  (`tls internal`) pulls in go-jose v3 through smallstep. Several go-jose advisories (CVE-2026-116585, -116586,
  -116587 and the ones fixed in v4.1.7) have no fixed v3 release, and Caddy still requires v3.0.5 through
  smallstep/certificates v0.30. go-jose only parses untrusted JWS and JWK input in Caddy's ACME server, which
  SlowShield never enables, and its admin API is off; a test keeps it that way. The findings are accepted until Caddy
  moves to smallstep/certificates v0.31.0 or later, the first release on go-jose v4.
* **Runtime**: non-root UID/GID 65532, read-only root filesystem, `/data` the only writable volume,
  `/tmp` a small `noexec` tmpfs, all capabilities dropped, `no-new-privileges`, default seccomp, memory/PID
  limits; Kubernetes manifests meet the *restricted* Pod Security Standard, with a default-deny
  NetworkPolicy (egress: DNS, HTTPS, OTLP).
* **TLS** (Caddy): TLS 1.3 only by default; X25519MLKEM768 hybrid post-quantum key exchange first;
  ECDSA P-256 certificates; HTTP/3; HSTS; `strict_sni_host`; no `Server` header. Certificates via ACME,
  mounted files or Caddy's internal CA.
* **Secrets**: GitHub token via `GITHUB_TOKEN_FILE` (Docker/Podman/Kubernetes secrets), never baked into
  images or logged (log fields named like tokens are redacted).
* **UI**: public and read-only by default. With UI sign-in on (`SLOWSHIELD_AUTH=oidc`,
  [authentication.md](authentication.md)), people sign in with OpenID Connect (Authorization Code with PKCE,
  `state` and `nonce`, PAR when the IdP has it, `private_key_jwt` or a client secret) and get a role from the IdP;
  `SLOWSHIELD_UI_REQUIRE_LOGIN=true` closes the UI to anyone else. Sessions are server-side (the browser holds a
  random ID in a `__Host-` cookie, `Secure; HttpOnly; SameSite=Lax`) and are checked with the IdP again every
  15 minutes, so a person the IdP signs out or disables loses the UI too. ID tokens are checked against the
  IdP's keys (RS256, PS256 or ES256 only). For a single-user deployment, `SLOWSHIELD_AUTH=password` signs in one
  Admin with a password stored as a salted SHA-256 hash; failed attempts are slowed down and capped per address, and
  the password should be long and random because SHA-256 is fast. The package proxy never needs a sign-in.

## Privacy

Client IP addresses are stored only on security events (blocked, tampered, fail-open, too-new downloads),
taken from `X-Forwarded-For` only when the peer is a trusted proxy, and erased after
`client_ip_retention_days` (default 30). Set `record_client_ip = false` to never store them. With UI sign-in on, the
same applies to the activity log's client IPs; the users table keeps only what a person's ID token says about
them (subject, name, email) and the claim values that gave their role, never their full group list.

## Supply chain of SlowShield itself

`uv.lock` with hashes; GitHub Actions pinned by commit SHA and audited by zizmor (pedantic persona);
release builds run without shared caches; images carry SBOM and SLSA provenance attestations; Dependabot
updates everything with a 7-day cooldown.

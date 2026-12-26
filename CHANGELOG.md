# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security
- PyPI: a block or advisory for a version now covers every spelling of it. PEP 440 makes `1.0` and `1.0.0` the same
  version, but an advisory naming one didn't match files named with the other, so those weren't blocked.

## [0.0.15] - 2026-12-25

0.0.14 was tagged but never published: a release test read the image name after the test setup had cleared it, so
the release stopped before any image was tagged. Its changes are released as 0.0.15.

### Added
- UI sign-in with OpenID Connect ([#64](https://github.com/squirro/slowshield/issues/64), docs/authentication.md). Off
  by default: without `SLOWSHIELD_AUTH`, the UI stays public and read-only as before, and the package proxy never needs
  a sign-in whatever is set. With `SLOWSHIELD_AUTH=oidc`, people sign in with their IdP (Authorization Code with PKCE,
  `state` and `nonce`; PAR when the IdP has it; `private_key_jwt` or a client secret) and get a role: Viewer, User or
  Admin, from a list-valued claim (`SLOWSHIELD_OIDC_ROLES_CLAIM`) or verified-email rules, worked out again at every
  sign-in. `SLOWSHIELD_OIDC_REQUIRE_CLAIMS` refuses anyone whose claims don't match (`claim=value`; `claim=a|b` for
  either value, e.g. any of several roles). `SLOWSHIELD_UI_REQUIRE_LOGIN=true` sends anyone not signed in straight to
  the IdP. Sessions live in the database, and a silent check with the IdP every 15 minutes ends a session the IdP
  ended; an outage the browser reports keeps a session for one more interval at most. Built only on what Keycloak,
  Okta, Entra ID and Google Workspace all support; tested end to end with Keycloak.
- Password sign-in (`SLOWSHIELD_AUTH=password`) for single-user deployments: the UI stays read-only, and a Sign in
  button makes the one configured user an Admin. The password is stored as an scrypt hash (Python's standard library,
  OWASP's parameters), made with `slowshield auth hash-password` or a line of `python3` as docs/authentication.md shows.
  Failed sign-ins are slowed down and capped per address (per /64 network for IPv6).
- Users and Activity pages for Admins: who signed in, with which role and why; sign-ins, refused sign-ins, sign-outs
  and admin actions, with a CSV export. Admins can disable a user on an instance (their sessions end at once).
- Fast-tracks: an Admin releases a held-back version before its delay is up, with a message saying why; a User
  requests one with a message, and a second person (a User or an Admin) approves or rejects it with theirs. Versions
  with an advisory or block, or seen tampered with, can't be fast-tracked, and blocks and tamper checks still apply
  when a fast-tracked version is served. Admins can revoke a fast-track. Every step is in the Activity log. A shield
  wall leader's fast-tracks reach its followers with its policy, after the hour's hold-down
  (`SLOWSHIELD_SHIELDWALL_FAST_TRACKS=off` refuses them).
- With sign-in on, confirming a shield wall leader takes an Admin, and the Shield wall page shows who confirmed it.
- `slowshield auth client-cert` creates the client key and prints the certificate to register at the IdP (the
  assertion's `kid` is what Keycloak derives from that certificate: the SHA-256 of the key's SubjectPublicKeyInfo);
  `slowshield users list|disable|enable|logout-all`.
- Metrics `slowshield_auth_logins_total`, `slowshield_auth_rechecks_total` and `slowshield_auth_sessions_active`.
- `SLOWSHIELD_SHIELDWALL_EXCEPTIONS_BELOW_FLOOR=online` (Helm: `shieldwall.exceptionsBelowFloor`): a shield wall
  follower takes its leader's exceptions as they are, below the floor too (a package released without a delay, say),
  while its last sync with the leader is under 15 minutes old. Once it isn't, the 1-day floor applies again on every
  worker, until the next sync. The leader's default delay is always floored, and a new exception still waits the
  hour's hold-down. Off by default: it gives up the floor's protection for the leader's exceptions.

### Changed
- slowshield.org has a new design, and a page for each ecosystem: the supply-chain attacks it has seen, which of them
  SlowShield's wait would have held back, and the setup. The guide has a new page on sign-in.
- Dependencies released up to 2026-12-16 (the 7-day wait), among them cryptography 51.0.1, granian 2.8.10,
  msgspec 0.23.0, pyreqwest 0.16.0, starlette 1.10.0, uvloop 0.24.0 and OpenTelemetry 1.46.1. The images build on
  Amazon Linux 2023 2023.12.20261215.0. The website deploys with Wrangler 4.174.0.

### Security
- The observability stack runs Grafana 13.2.9 (was 13.2.4) in compose, Quadlet and the `slowshield-observability`
  Helm chart: CVE-2026-142621 (critical) let a Viewer crash Grafana and possibly run code on it through SQL
  expressions, which are on by default from Grafana 13.1.0. Anonymous access stays off in all three.
- Python 3.15.3 (from 3.15.0) in the images and in CI, with the security fixes of 3.15.1 to 3.15.3. Among them,
  `ssl` refuses certificate chains that contain the compromised eMudhra intermediate CA keys (CVE-2026-115557), a
  backstop for trust stores that haven't dropped them yet. uv 0.13.16 installs it: 0.13.15 is the first uv that
  knows 3.15.3.
- `slowshield-caddy` builds Caddy 2.11.9 from source with Go 1.26.12 and golang.org/x/net v0.64.0, because no Caddy
  release carries Go's October and December fixes yet. They cover the HTTP/2 server Caddy runs as the TLS edge
  (GO-2026-6603 Trailer memory exhaustion, GO-2026-6611 and GO-2026-6612 flow control, GO-2026-6617 HPACK encoder race,
  GO-2026-6610 malformed framing headers), HTTP/1 CONNECT desynchronization (GO-2026-6605, GO-2026-6613), Range and
  MIME header limits (GO-2026-6609, GO-2026-6608), ECH in crypto/tls (GO-2026-6607), html/template (GO-2026-6599,
  GO-2026-6600), the distrust of compromised intermediates in crypto/x509 (GO-2026-6809) and, with Go 1.26.12, an
  HTTP/1 server crash in MaxBytesReader (GO-2026-6859), the reverse proxy's CPU use on many trailers (GO-2026-7052),
  IDNA CPU use (GO-2026-7051, also fixed in x/net v0.64.0), HTTP/2 connections through an HTTPS proxy pooled under the
  wrong authority (GO-2026-7049), and memory and allocations in media type and multipart parsing (GO-2026-7039,
  GO-2026-7037). x/net v0.64.0 is taken inside the 7-day cooldown as a security exception. The build uses upstream's main package, flags and build tags, so
  `caddy version` and `caddy list-modules` are as before; the Go toolchain from go.dev is pinned by SHA-256, the
  modules by `containers/caddy/build/go.sum`, and before a bump the Caddy source is checked against Caddy's
  cosign-signed release source. The image goes back to the official release binary with the next Caddy release that
  ships these fixes.
- go-chi/chi v5.4.0 in the Caddy build (GHSA-j6qf-3m9c-vwj3: client IP spoofing in `ClientIPFromXFF`, reached
  through Caddy's ACME server module), and the build module's `go` line names Go 1.26.12, the toolchain it is
  built with.
- go-jose/go-jose v4.1.7 in the Caddy build (reached through the OIDC provisioner of Caddy's PKI module):
  CVE-2026-116587 (a crafted RSA key in a JWK costs cubic CPU time to validate), and GHSA-p9j4-2j95-j4rv,
  GHSA-27pc-rm86-68pq, GHSA-r39w-98wm-9pp6, GHSA-c67m-wr4h-2ccg and GHSA-v6h2-qj3f-2h6v (header override, panics and
  denial of service). v4.1.7 is taken inside the 7-day cooldown as a security exception.
- No go-jose v3 in the Caddy build any more: smallstep/certificates v0.31.0 and go.step.sm/crypto v0.96.1, ahead of
  what Caddy 2.11.9 pins, move Caddy's PKI module to go-jose v4 (now v4.1.9). The unmaintained v3 line has no fixed
  release for CVE-2026-116585, CVE-2026-116586 and CVE-2026-116587; SlowShield's Caddy never gave it untrusted input
  (docs/security.md), and now it isn't in the binary at all. The override goes once a Caddy release pins them itself.
- klauspost/compress v1.20.2 in the Caddy build (GHSA-fpmh-frq8-7rj8: a zstd frame of two blocks panics the decoder).
- OpenTelemetry Go v1.47.0 in the Caddy build (GHSA-q7gw-24fr-5p69: attribute values made of U+FFFD runes bypass
  the attribute length limit).
- opentelemetry-api, -sdk and -exporter-otlp-proto-http 1.45.2 (GHSA-mf5v-w3w3-f6cg: parsing a crafted
  `traceparent` header takes quadratic time).

## [0.0.13] - 2026-10-25

### Added
- Composer (PHP): Packagist through SlowShield at `/composer/` ([docs/design/composer.md](docs/design/composer.md)).
  A version's publish time is Packagist's `published-time`, never the author's `time`; one in the future counts as
  now. The time belongs to the version's commit: a branch's new commit, or a tag moved on a mirror, is timed afresh.
  Versions younger than the delay are left out of the metadata, and a lock file that pins one gets `425 Too Early`
  with a warning Composer prints. Every dist comes through SlowShield over HTTPS, checked against its first
  download; GitHub archives built again with the same files are not tampering, and an archive that can't be read is
  refused. A dist is judged by every version on its commit. Malware from OSV and GitHub is refused with `451`,
  Packagist's malware list and security advisories reach Composer, and `composer audit` works. Brand-new packages
  are held too (`upstreams.composer.fail_open = false`). Needs Composer 2.10 or later. The Setup page has the
  commands, a `composer.json`, and a line that points a lock written against packagist.org at SlowShield;
  slowshield.org has a PHP guide.
- RubyGems (Ruby) at `/rubygems/` (https://github.com/squirro/slowshield/issues/17): Bundler uses SlowShield as a
  mirror of rubygems.org (`bundle config set --global mirror.https://rubygems.org <public_url>/rubygems`), `gem` as
  its only source in `~/.gemrc`; Gemfiles and `Gemfile.lock` keep naming rubygems.org. Each version and platform is
  judged by its own `created_at`, so a platform gem pushed late for an old version waits too. Held and blocked
  versions are left out of the compact index; a download of one gets `425 Too Early` or `451`. Every `.gem` is
  checked against the index's sha256 and its first-seen fingerprint, and every `.gemspec.rz` against its first-seen
  fingerprint. Brand-new gems are held (`upstreams.rubygems.fail_open = false`). `gem search`, `gem outdated` and
  `gem update` need rubygems.org's full index, which SlowShield doesn't serve. The Setup page has Bundler's mirror
  and its `cooldown` (Bundler 4.0.13 and later), and the `.gemrc`; Helm: `ecosystems.rubygems.enabled`; the website
  has a Ruby guide.

### Security
- Package-name checks no longer accept a name with a trailing newline, in every ecosystem. Before, `rails\n` passed
  as a gem name, and the blocklist, which names `rails`, didn't match it.
- OpenTelemetry 1.45.1 (GHSA-xcq7-p3pf-p88h: unbounded `tracestate` parsing) and certifi 2026.10.19
  (GHSA-6q48-6c7w-9gw2: emSign roots with compromised intermediates). certifi is the CA bundle the OTLP exporter
  uses for HTTPS; package downloads use the system store, which distrusts emSign since 0.0.10. The website's
  Wrangler gets undici 7.30.1 (GHSA-xjj6-f33q-929c).

## [0.0.12] - 2026-10-24

### Added
- Shield wall: several SlowShield instances working as one, a leader and its followers
  ([docs/design/shieldwall.md](docs/design/shieldwall.md), https://github.com/squirro/slowshield/issues/34). Run in
  production across three regions, on hosts and on Kubernetes with the Helm chart.
  - Pairing: `slowshield wall invite` on the leader prints a join string (single use, 10 minutes, `--minutes` up to
    60); a follower started with it (`SLOWSHIELD_JOIN`) checks the leader's key and asks for a click on Join on its
    Shield wall page, or joins by itself with `SLOWSHIELD_JOIN_CONFIRM=auto`. Every message is signed with the
    instances' Ed25519 keys. A follower that has joined ignores a join string, so automation can leave it set
    ([docs/operations.md](docs/operations.md)).
  - An instance keeps its role across restarts: a follower syncs with the leader it stored, and only
    `SLOWSHIELD_SHIELDWALL_ROLE=standalone` takes an instance out of the shield wall.
  - The leader's overview, security timeline and CSV cover every instance, and narrow to one instance (the leader
    included), a location or a label. Followers report their statistics and events exactly once, including their
    history at pairing and what they queued while the leader was away.
  - The leader's Shield wall page lists every instance with its location, labels, version and last contact, and what
    each served in the last 24 hours: installs, packages, data, and how much came from its own cache, through the
    leader, or from the registries.
  - Followers take the leader's policy and blocks: stricter settings at once, looser ones after an hour and never
    below `SLOWSHIELD_SHIELDWALL_MIN_DELAY_DAYS` (1 day); a block the leader lifts stays a day. Their own stricter
    settings and their own exceptions stay in force. Takedowns, tamper flags, tag history and Maven, Cargo and NuGet
    listing times come down too, with the leader's observation times bounded by how recently the follower synced.
  - Package files come through the leader's cache when it is up (`SLOWSHIELD_SHIELDWALL_VIA_LEADER`), checked by the
    follower as always, so the wall downloads each file from the registries once; a follower that can't reach its
    leader works on its own.
  - The leader compares every follower's first fingerprint of a file with its own; a follower that saw different
    bytes refuses the file, and the leader records it. A follower's fingerprint only ever refuses a file on that
    follower, and one that names another package or version than the leader's record of the file is refused.
  - A follower must trust its leader's certificate, and the shipped stacks default to Caddy's private CA: Helm
    `shieldwall.leaderCaSecret` (the chart refuses a follower without it, unless `shieldwall.leaderPubliclyTrusted`),
    Compose `LEADER_CA_SECRET_FILE`. A follower that lacks it says so on its Shield wall page.
  - The leader sends `fail_open` for every ecosystem it has. A follower skips the settings for an ecosystem it
    doesn't know, with a warning that names it, and applies the rest of the policy.
  - Settings in a follower's own config count against its leader's policy (stricter wins), so the shipped configs
    leave `default_delay_days`, `enforce_age_on_download` and `fail_open` commented out.
- One Tailscale Service name for many instances, on hosts (`tailscale serve --service`) and on Kubernetes, and a Helm
  follower of a leader that is only on a tailnet: [docs/tailscale.md](docs/tailscale.md), with example manifests in
  [deploy/helm/slowshield/examples](deploy/helm/slowshield/examples).

## [0.0.11] - 2026-10-24

### Added
- `setup_url` (`SLOWSHIELD_SETUP_URL`): the URL the Setup page gives clients, when it isn't `public_url`. Moving
  clients to a new name (a Tailscale Service, say), an instance keeps answering under `public_url` and keeps its
  npm, Cargo and NuGet URLs there, so existing clients go on working, while new ones are set up with the new name.
- Helm: `hostAliases` for the pod, for a host the cluster can't resolve, such as one only on a tailnet: its name
  can point at an in-cluster egress proxy (a Tailscale egress Service, say) and keep its URL and certificate.

### Fixed
- UI: the filter dropdowns match the design, in light and dark mode; before, they had the browser's native look.

## [0.0.10] - 2026-10-24

### Changed
- Python 3.15.0, the stable release, instead of 3.15.0rc2, in the images (GIL and free-threaded), CI and
  `.python-version`. The patch version is pinned, so a newer uv no longer changes the interpreter.

### Security
- The images no longer trust emSign ECC Root CA - G3, emSign ECC Root CA - C3 and emSign Root CA - C1, which Amazon
  Linux 2023 still ships. Eight intermediates under G3 have compromised keys (GHSA-6q48-6c7w-9gw2), and Mozilla has
  dropped all three. Before, an on-path attacker holding one of those keys could have intercepted SlowShield's
  upstream requests and Caddy's ACME requests. The image build fails if one of them is still in the bundle.
- uv 0.13.4 in the image builder and CI. Earlier versions trust emSign ECC Root CA - G3 in their bundled root
  certificates, and eight intermediates under it have compromised keys (GHSA-hq85-5cpj-mr62, critical). Taken
  inside the 7-day dependency cooldown as a security exception.
- SlowShield no longer asks registries for Brotli-compressed metadata, so it never decodes a Brotli stream. It
  was not affected by CVE-2026-111497 ("Node2Shell", in the C Brotli decoder): its decoder is the Rust port in
  pyreqwest, and the images ship no libbrotli. Registries send gzip instead. A metadata or `npm audit` response in
  an encoding SlowShield didn't ask for is refused as an upstream error instead of being parsed or passed on.

## [0.0.9] - 2026-10-10

### Added
- NuGet (C#) at `/nuget/`: nuget.org through SlowShield ([docs/design/nuget.md](docs/design/nuget.md),
  https://github.com/squirro/slowshield/issues/38). Clients use a `NuGet.Config` with `<clear/>` and one source
  named `nuget.org` at `/nuget/v3/index.json`. The Setup page has the file, a command for CI and images, and a
  `Directory.Build.props` that fails the build on `NU1603` (a held version skipped for a higher one). The guide has
  a page for C#: https://slowshield.org/docs/csharp/.
  - SlowShield writes the service index itself: the flat container, one SemVer 2 registration hive, vulnerability
    data (NuGetAudit keeps working) and search. The upstream URLs come from `[upstreams.nuget]`, so the hosts it may
    reach stay fixed.
  - Versions younger than the delay or blocked are left out of the flat container, the registration pages
    (recounted and rebounded, empty pages dropped) and search results. A download of one gets `425 Too Early`
    with `Retry-After`, or `451`. A version's publish time is its registration `published`, never earlier than
    first seen; an unlisted version that never had a real date is timed from when SlowShield first listed it.
  - A registration is kept as nuget.org sent it and a page decoded only to serve it, so the largest (Uno.WinUI,
    5,451 versions, 115 MB) take about their size in memory; one over 256 MB is refused with a `503`.
  - Every `.nupkg` is checked against the catalog's `packageHash` (SHA512) and its first fingerprint, and never
    changed, so the repository signature stays valid. A package nuget.org signs again is refused as tampering, cached
    or not.
  - Ids and versions use nuget.org's spellings (lower case, normalized: `1.0` and `1.0.0.0` are `1.0.0`) in every
    key, exceptions and blocks included; other spellings in a path are a `404`. Malware from OSV `NuGet` and
    GitHub `nuget`. `fail_open` is off, as for Maven and Cargo. `SLOWSHIELD_NUGET_ENABLED`, Helm
    `ecosystems.nuget.enabled`.

### Changed
- The shipped configs (Compose, Podman, Helm) leave `default_delay_days`, `enforce_age_on_download` and `fail_open` at
  their defaults, commented out.
- A sha512 mismatch is reported as "sha512 does not match the registry digest" (npm and NuGet), not as npm's
  `dist.integrity`.

### Security
- A file whose registry digest changed since it was first served (npm's `dist.integrity`, the sha256 on PyPI and
  crates.io) is refused as tampering even when a verified copy is cached; before, the cached copy was served.

### Fixed
- Caddy capped `npm audit` requests at 16 KB instead of 10 MB: every matching `request_body` limit applied, the
  catch-all's too.

## [0.0.8] - 2026-10-07

### Added
- Container images at `/v2/`, the OCI distribution API, for pulls ([docs/design/oci.md](docs/design/oci.md),
  https://github.com/squirro/slowshield/issues/22). Built in: docker.io, ghcr.io, quay.io, registry.k8s.io, gcr.io,
  mcr.microsoft.com and public.ecr.aws.
  - Tags lag behind: a tag resolves to the newest digest it has pointed to for the delay, so `nginx:latest` keeps
    working, about a week behind. A tag's time is when it got that digest: from the Docker Hub API, Quay's tag
    history, Artifact Registry's upload times or MCR's catalog where the registry has one, and SlowShield's own
    first sight, whichever is earlier.
  - A pinned digest that is too new, a blocked image and a digest the registry took down are refused with `403` and
    a message Docker, Podman, BuildKit, skopeo and crane print (containerd 2.2 and older show only the status).
  - During an instance's first `default_delay_days`, tags it has no history for are served at their current digest
    and recorded as fail-open; `upstreams.oci.fail_open = false` is strict from the start.
  - Manifests are checked against their digests and kept by digest; blobs are checked while streaming. Layers aren't
    stored unless `upstreams.oci.layer_cache_gb` is above 0, which keeps them in a separate store (Helm:
    `persistence.ociLayers`). Redirects go only to each registry's `download_hosts`, without the registry token.
  - Docker Hub pulls: tags are resolved with `HEAD`, which doesn't count, and each manifest is fetched once for all
    clients. `username` and `token_file` add a Docker Hub token; `slowshield_oci_ratelimit_remaining` shows what is
    left.
  - The Setup page has containerd and Kubernetes, Docker, Podman (also CRI-O, Buildah and skopeo), BuildKit and
    image names, checked with the real clients: containerd, Docker's containerd image store and Podman don't go
    around SlowShield; BuildKit and Docker's classic store pull from the registry after a refusal, which the page
    says. The package page shows every digest each tag pointed to.
- An Agent Skill, `plugins/slowshield`, that teaches coding agents to set up every package manager and container
  runtime for SlowShield and what its answers mean. Claude Code: `/plugin marketplace add squirro/slowshield`, then
  `/plugin install slowshield@slowshield`; other agents: https://slowshield.org/skills/slowshield.zip.
- Operator blocks for every ecosystem: `[[blocks]]` in `config.toml` refuses a package, a version, or an image
  repository, tag or digest, like a malware advisory. They apply on reload and are listed with source `config`.
- The Setup page links every tool to its guide on slowshield.org.

### Changed
- The UI names ecosystems by language, as slowshield.org does: Python, JavaScript, Go, Java, Rust and Containers
  instead of PyPI, npm, Go, Maven, Cargo and OCI. URLs, config, metrics and CSV exports keep the ids (`pypi`, `npm`,
  …).
- Digests are shortened wherever the UI shows a version (`sha256:3734a9c4892e…`), with the full value on hover.

### Fixed
- Links from the security events to a package that was only ever refused, never served, led to "not found"; such a
  package now has a page.

## [0.0.7] - 2026-10-06

### Added
- Cargo at `/cargo/`: a sparse registry that replaces crates-io in `$CARGO_HOME/config.toml`
  ([docs/design/cargo.md](docs/design/cargo.md), https://github.com/squirro/slowshield/issues/16). Cargo.lock keeps
  crates.io as its source and checksums. Needs cargo 1.68 or later.
  - Index files pass through byte for byte, except that versions too new or blocked are marked
    `"yanked":true`, so cargo resolves to an older version. A Cargo.lock that pins one gets `403` with the time it
    becomes available and the `cargo update --precise` command for the newest version allowed; malware gets `451`.
    Cargo prints both. Upstream failures are `503`, which cargo retries.
  - A version's publish time is its `pubtime` in the index, which crates.io sets. The first one seen is kept, so a
    rewritten index can't move it earlier. No requests to the crates.io API.
  - Downloads are checked against the index's `cksum` (sha256) and fingerprinted; static.crates.io is always asked
    for the index's exact spelling of the name.
  - Crate names match in crates.io's canonical form (lower case, `-` as `_`) in exceptions, advisories and the UI.
  - `fail_open` is off for Cargo: crates none of whose versions is old enough are held too.
- The OSV feed also takes RustSec's malware advisories (category `malicious`) that have no `MAL-*` counterpart: most
  crates RustSec reports as malware never got one. GitHub's malware advisories for Rust are read too.
- The Setup page has Cargo: the `config.toml`, and a one-line command for CI and Dockerfiles (the official `rust`
  images set `CARGO_HOME`, so `~/.cargo` isn't read there).

- The Setup page also sets the package managers' own release age, 3 days, where they have one (pip, uv, Poetry,
  PDM, npm, pnpm, Yarn, Bun), as a second layer: a release then still waits on a machine that goes around
  SlowShield, or when SlowShield serves a brand-new package because nothing is old enough yet (fail-open). In
  normal use only SlowShield holds anything, since its delay is longer. A switch turns it off; each tool shows the
  version it needs, and what older versions do with the setting. Never more than SlowShield's own delay. uv's and
  PDM's go in `pyproject.toml` only: uv records the setting in `uv.lock` (an environment variable on one machine
  breaks `uv sync --locked` on another), and PDM doesn't keep its command-line flag.

### Changed
- Cargo is shown in `#DEA584` (GitHub's Rust colour) in the UI and in Grafana.

## [0.0.6] - 2026-10-06

### Added
- Maven repositories at `/maven/` for Maven, Gradle, sbt and Coursier ([docs/design/maven.md](docs/design/maven.md),
  https://github.com/squirro/slowshield/issues/18). `/maven/all/` serves Maven Central and Google Maven behind one
  URL for a `settings.xml` mirror; `/maven/central/`, `/maven/google/` and `/maven/gradle-plugins/` serve each
  repository (Gradle's init script uses those), and operator repositories go under `/maven/<id>/`.
  - `maven-metadata.xml` leaves out versions that are too new or blocked, with `<latest>`/`<release>` and the
    checksum files recomputed. Files that are too new get `425 Too Early`, which Maven and Gradle show as the reason
    and re-request on the next build. Malware gets `451`; upstream failures `503`, never a `404` Maven would cache.
  - A file's publish time is its `Last-Modified` on the repository, or when SlowShield first saw the version listed,
    whichever is earlier, so a file added to an old version later is held on its own.
  - Downloads are checked against Central's `x-checksum-sha1`, the `.sha1` file, or the sha256 in the Plugin
    Portal's path, and fingerprinted. Responses carry `X-Checksum-Sha1`, so Maven skips checksum requests.
  - OSV and GitHub malware advisories for Maven feed the blocklist, matched in Maven's version order (`1.0` = `1.0.0`).
  - Metadata SlowShield can't filter is refused with `503`, never passed on unfiltered.
  - A cached file is judged again by its own recorded `Last-Modified` (migration `0004_artifact_published`), so it is
    held again when the policy gets stricter, without a request upstream.
- `fail_open` per ecosystem (`upstreams.<ecosystem>.fail_open`). Maven defaults to off: brand-new artifacts are held.
- The Setup page has Maven (`settings.xml`), Gradle (init script), sbt and Coursier.

### Changed
- Maven is shown in Java orange `#ED8B00` (Maven's own red is too close to npm's), in the UI and in Grafana.
- CI: the performance comparison on pull requests (k6 against the base branch, and the micro benchmarks) can be
  skipped with the `skip-perf` label, and release pull requests (branches `release-*`) skip it. Releases no longer
  run a performance gate against the previous release, only the end-to-end tests and the observability smoke test
  on the release images.

## [0.0.5] - 2026-10-05

### Added
- Go modules at `/go/`: set `GOPROXY=https://<host>/go` (without `,direct`). Versions younger than the delay are left
  out of version lists, and requests for them get `403` with a `Retry-After` header and a message the go command
  prints. Known malware gets `451`, never `404`/`410`, so a `,direct` fallback can't go around SlowShield either.
  `.mod` and `.zip` downloads are checked against the `h1:` hashes in `sum.golang.org` and against their first-seen
  fingerprint. The checksum database itself is proxied at `/go/sumdb/sum.golang.org/`, so clients need no other
  route out. A version's publish time is when proxy.golang.org first stored it (the `Last-Modified` of its `.mod`),
  never the commit time, which authors can backdate. It is looked up once per version, at no extra load on the
  upstreams beyond one `HEAD` ([docs/design/go.md](docs/design/go.md),
  https://github.com/squirro/slowshield/issues/15). `@latest` of a module without tags answers with the newest
  commit known to be old enough when the newest one is too new. OSV and GitHub malware advisories for Go feed the
  blocklist.
  Configuration: `[upstreams.go]`, `SLOWSHIELD_GO_ENABLED`, Helm `ecosystems.go.enabled`.
- The Setup page and slowshield.org set `GOPROXY` in the shell setup, and the tool finder has Go.
- A nightly check that proxy.golang.org's `Last-Modified` still matches index.golang.org, and Go perf scenarios
  (`go_list`, `go_mod`). The perf gate reports a scenario the baseline release doesn't serve yet without comparing it.

### Changed
- Ecosystems are shown in their logos' primary colours, in the UI and the Grafana dashboards: PyPI `#3775A9`, npm
  `#CB3837`, Go `#00ADD8`, the same in light and dark mode.

### Fixed
- Chart axes in the UI show round, distinct values, with each gridline at its value. Small counts used to repeat
  labels (a peak of 2 read `0, 1, 2, 2`).

## [0.0.4] - 2026-10-04

### Added
- The Setup page follows slowshield.org: one global shell setup (bash on Linux, bash on macOS, zsh, fish) filled in
  with this instance's URLs and preselected from the visitor's OS, a one-line install to try it, a tool finder (type
  `poe` for Poetry, `ya` for Yarn) for pip, uv, Poetry, PDM, Pipenv, npm, pnpm, Yarn and Bun, and CI/Dockerfile
  snippets. Its shell and install snippets come from the same file as the website's
  (`src/slowshield/ui/snippets.toml`), and an end-to-end test runs every one of them in bash, zsh and fish against
  the stack, including Debian 12's pip 23.0.1.

### Changed
- One host, one path per ecosystem ([docs/design/routing.md](docs/design/routing.md)). The UI lives entirely
  under `/ui/`: the dashboard moved from `/` to `/ui/` (`/` redirects there) and assets from `/static/` to
  `/ui/static/`. The root paths SlowShield answers on are a fixed list, with names reserved for every ecosystem
  on the roadmap.
- The Setup page shows path URLs only (`/pypi/simple/`, `/npm/`).

### Deprecated
- Per-ecosystem hostnames (`upstreams.pypi.hostnames` / `SLOWSHIELD_PYPI_HOSTNAMES`, `upstreams.npm.hostnames` /
  `SLOWSHIELD_NPM_HOSTNAMES`, Helm `ecosystems.*.hostnames`), the root PyPI alias (`/simple/`, `/packages/`) and
  `/static/`. They keep working until 0.1, log a startup warning (hostnames), show a notice on the Setup page,
  and are counted in `slowshield_legacy_routing_requests_total` so operators can see when nothing uses them.

### Security
- Values shown in copy-paste shell snippets can no longer carry shell syntax (reported by Aikido). With
  `local_http` on, a loopback `Host` header such as `localhost:$(id)` was echoed into the Setup page and npm
  tarball links; only well-formed hosts with a numeric port qualify now. `public_url` and
  `upstreams.npm.public_url` must be plain `http(s)://host[:port][/path]` URLs (no query, credentials or
  special characters), and the snippet renderer refuses anything else. A config with such a URL now fails to
  load instead of being served.

### Fixed
- The UI's CSS and JavaScript URLs are versioned by content instead of the release, so an image rebuilt under the
  same version no longer leaves browsers on stale assets.
- With npm hostnames configured, clients using `/npm/` got tarball links on the npm hostname, which then ended
  up in their lockfiles. Tarball links now follow the route the client used.

## [0.0.3] - 2026-10-04

0.0.2 was tagged but never published: its release stopped at the performance gate, which counted the expected
HTTP 451 responses of the blocked-package scenario as errors. 0.0.3 has the same changes plus that fix.

### Fixed
- pip 22.3 to 23.1, including Debian 12's pip 23.0.1, crashed (`TypeError: unhashable type: 'dict'`) on every
  install through the JSON simple index: it carried the metadata hashes under the `dist-info-metadata` key that
  PEP 714 retired. The index now uses `core-metadata` and `data-dist-info-metadata`, as PyPI does, and its ETag
  changes with the rendering, so clients holding the old index fetch the new one.
- Quick start (README and website): the install example runs pip in a throwaway virtualenv, since Homebrew and
  current Linux Pythons refuse pip installs outside one, and bash on macOS gets its own shell setup
  (`~/.bash_profile`, which Terminal's login shells read).
- A failed feed sync, for example with the registry unreachable at startup, was retried only after the poll
  interval (60 minutes by default), so a fresh install could run that long without a malware blocklist. Failed
  syncs are now retried after 1, 2, 4 ... minutes, up to the poll interval.
- Release performance gate: the blocked-package scenario treats 451 as success, the harness waits for its fake
  registry and for the malware feed before measuring, and pull requests run the scenario too.

## [0.0.1] - 2026-10-02

First open-source release, in Python 3.15.

### Added
- PyPI simple API (PEP 503/691, JSON and HTML, PEP 658 metadata, PEP 700 upload times, PEP 740
  provenance links) with **per-file** release-age filtering.
- npm registry proxy: full and abbreviated (`application/vnd.npm.install-v1+json`) packuments, scoped
  packages, dist-tag recomputation, preserved signatures/attestations, `npm audit` pass-through.
- Release-age enforcement on **direct downloads** (403 + `Retry-After`), closing the lockfile bypass.
- Verified on-disk artifact cache (content-addressed, LRU, periodic scrub, zero-copy serving).
- Integrity verification against registry digests (sha256, PyPI path blake2b-256, npm sha512/sha1) in
  addition to trust-on-first-use fingerprints; tampered downloads are aborted before completion.
- OSV incremental sync and GitHub Advisory REST feed with version ranges and withdrawn advisories; the
  GitHub feed is optional and reports `missing_token` in the UI and metrics.
- Known-malicious versions that the registry has since removed are refused with 451 and recorded as blocked,
  so a lockfile pinned during an attack window shows up as a security event.
- Web UI: dashboard with trends and upstream-offload figures (traffic saved, fetched from upstream, upstream
  requests saved) from a 1-hour range up, package explorer and detail pages, leaderboards (incl. new
  dependencies), security timeline with CSV export, blocklist explorer, feed status, client setup snippets.
- Low memory use: upstream documents and rendered responses live in one SQLite file shared by all workers
  (`data_dir/metadata-cache.db`, `cache.metadata_max_mb`, default 1 GB) and survive restarts; workers keep
  only parsed documents and small responses in memory, within `cache.metadata_memory_mb` (default 64 MB
  across workers). `serve` warns when the workers and the memory budget do not fit the container's memory
  limit.
- `SLOWSHIELD_LOCAL_HTTP`: plain HTTP for localhost so local clients work without trusting Caddy's CA; the
  Setup page and npm tarball URLs follow it.
- OpenTelemetry traces, metrics and logs; Grafana stack examples (Alloy, Prometheus, Loki, Tempo, Grafana)
  with dashboards and alert rules for Docker Compose, rootless Podman (Quadlet) and Kubernetes (Helm).
- Caddy front end with TLS 1.3, post-quantum hybrid key exchange, HTTP/3, ACME / file / internal CA modes.
- Distroless Amazon Linux 2023 images (amd64 + arm64), non-root, read-only, published as
  `ghcr.io/squirro/slowshield` and `ghcr.io/squirro/slowshield-caddy` with SBOM and provenance attestations.
- Performance A/B regression gate on every release.

### Security
- `slowshield-caddy` ships Caddy 2.11.6 built with Go 1.26.8, which fixes 32 known vulnerabilities in Caddy
  2.11.4's Go standard library and bundled modules (x/crypto, x/net, x/text, grpc, OpenTelemetry, cel-go),
  including CVE-2026-39821 (critical). Taken inside the 7-day dependency cooldown as a security exception,
  after verifying the release's cosign signature and checksums.

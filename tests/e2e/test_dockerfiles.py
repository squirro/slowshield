"""Static checks on the container definitions (run in the normal test suite, no Docker needed)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONTAINERS = ROOT / "containers"
OWNED = ("slowshield", "caddy", "fakeupstream")
AL2023 = re.compile(r"^public\.ecr\.aws/amazonlinux/amazonlinux:2023(-minimal)?@sha256:[0-9a-f]{64}$")


def _shared(text: str) -> str:
    start = re.search(r"^ARG AL2023=", text, re.MULTILINE)
    end = re.search(r"^FROM deps-\$\{BUILD_CACHE\} AS deps$", text, re.MULTILINE)
    assert start and end
    return text[start.start() : end.end()]


def test_fakeupstream_shares_the_dependency_layers() -> None:
    app = (CONTAINERS / "slowshield" / "Dockerfile").read_text()
    fake = (CONTAINERS / "fakeupstream" / "Dockerfile").read_text()
    assert _shared(app) == _shared(fake), "keep the stages up to `deps` byte-identical (shared BuildKit layers)"


def test_every_stage_is_amazon_linux_or_scratch() -> None:
    for dockerfile in (CONTAINERS / name / "Dockerfile" for name in OWNED):
        text = dockerfile.read_text()
        assert not re.search(r"^#\s*syntax=", text, re.MULTILINE), f"{dockerfile}: use BuildKit's built-in frontend"
        args = dict(re.findall(r"^ARG (AL2023)=(\S+)$", text, re.MULTILINE))
        assert AL2023.match(args["AL2023"]), f"{dockerfile}: base image must be AL2023 pinned by digest"
        stages = {m.group(2) for m in re.finditer(r"^FROM (?:--platform=\S+ )?(\S+) AS (\S+)$", text, re.MULTILINE)}
        for m in re.finditer(r"^FROM (?:--platform=\S+ )?(\S+)", text, re.MULTILINE):
            ref = m.group(1)
            by_cache = ref.endswith("-${BUILD_CACHE}") and {ref.replace("${BUILD_CACHE}", s) for s in ("on", "off")}
            assert ref in {"${AL2023}", "scratch"} or ref in stages or (by_cache and by_cache <= stages), (
                f"{dockerfile}: FROM {ref}"
            )
        for m in re.finditer(r"COPY --from=(\S+)", text):
            assert m.group(1) in stages, f"{dockerfile}: COPY --from={m.group(1)} must reference an internal stage"


def test_runtime_images_are_non_root_without_shell_entrypoints() -> None:
    for name in OWNED:
        text = (CONTAINERS / name / "Dockerfile").read_text()
        final = text[text.rindex("FROM scratch") :]
        assert "USER 65532:65532" in final
        entry = re.search(r"^ENTRYPOINT (\[.*\])$", final, re.MULTILINE)
        assert entry is not None and "sh" not in entry.group(1).split('"')[1::2], f"{name}: exec-form entrypoint"


def test_build_cache_off_uses_no_cache_mounts() -> None:
    for name, off_stage, selected in (
        ("slowshield", "FROM toolchain AS deps-off", "FROM deps-${BUILD_CACHE} AS deps"),
        ("caddy", "FROM go AS caddy-off", "FROM caddy-${BUILD_CACHE} AS caddy"),
    ):
        text = (CONTAINERS / name / "Dockerfile").read_text()
        off = text[text.index(off_stage) : text.index(selected)]
        assert "--mount=type=cache" not in off, name
        after = text[text.index(selected) :]
        assert "--mount=type=cache" not in after, name


def test_caddy_build_module_matches_the_dockerfile() -> None:
    """The Caddy image builds from containers/caddy/build; its labels and version check name the same release."""
    text = (CONTAINERS / "caddy" / "Dockerfile").read_text()
    go_mod = (CONTAINERS / "caddy" / "build" / "go.mod").read_text()
    pinned = re.search(r"^(?:require)?\s*github\.com/caddyserver/caddy/v2 v(\S+)$", go_mod, re.MULTILINE)
    assert pinned is not None
    assert set(re.findall(r"^ARG CADDY_VERSION=(\S+)$", text, re.MULTILINE)) == {pinned.group(1)}
    assert (CONTAINERS / "caddy" / "build" / "go.sum").is_file()
    assert re.search(r"^ARG GO_SHA256_AMD64=[0-9a-f]{64}$", text, re.MULTILINE)
    assert re.search(r"^ARG GO_SHA256_ARM64=[0-9a-f]{64}$", text, re.MULTILINE)
    # Go's October 2026 HTTP/2 fixes: Go 1.26.9 / 1.27.2 and golang.org/x/net v0.60.0 or later.
    go = tuple(int(p) for p in re.search(r"^ARG GO_VERSION=(\S+)$", text, re.MULTILINE).group(1).split("."))
    assert go >= (1, 26, 9) and (go[:2] != (1, 27) or go >= (1, 27, 2))
    net = re.search(r"^\s*golang\.org/x/net v0\.(\d+)\.\d+", go_mod, re.MULTILINE)
    assert net is not None and int(net.group(1)) >= 60


def test_caddy_builds_without_go_jose_v3() -> None:
    """The unmaintained go-jose v3 line has DoS and panic advisories with no fixed release (CVE-2026-116585/6/7).
    Caddy 2.11.9 would pull it in through smallstep, so go.mod raises smallstep/certificates and go.step.sm/crypto to
    their first releases on v4. A Caddy bump that brings v3 back fails here. See docs/security.md."""
    go_mod = (CONTAINERS / "caddy" / "build" / "go.mod").read_text()
    go_sum = (CONTAINERS / "caddy" / "build" / "go.sum").read_text()
    assert "github.com/go-jose/go-jose/v3 " not in go_mod
    assert "github.com/go-jose/go-jose/v3 " not in go_sum
    assert re.search(r"^\s*github\.com/go-jose/go-jose/v4 v4\.", go_mod, re.MULTILINE)


def test_caddy_never_parses_untrusted_jose() -> None:
    """go-jose only sees untrusted JWS/JWK in Caddy's ACME server, and the admin API could load one, so neither may
    ever be switched on, whichever go-jose the build has. See docs/security.md."""
    files = [CONTAINERS / "caddy" / "Caddyfile", *sorted((CONTAINERS / "caddy").glob("*/*.caddy"))]
    assert len(files) > 5
    for path in files:
        lines = [line.split("#", 1)[0].strip() for line in path.read_text().splitlines()]
        assert not any(line.split()[:1] == ["acme_server"] for line in lines), path
        assert not any(line.split()[:1] == ["admin"] and line.split()[1:2] != ["off"] for line in lines), path
    caddyfile = (CONTAINERS / "caddy" / "Caddyfile").read_text()
    assert re.search(r"^\{\n(?:\t.*\n|\n)*?\tadmin off$", caddyfile, re.MULTILINE)


def test_dockerignore_excludes_local_state() -> None:
    entries = {line.strip() for line in (ROOT / ".dockerignore").read_text().splitlines()}
    assert {".git", ".venv", "perf/results"} <= entries
    assert ".baseline" in entries or ".baseline/" in entries

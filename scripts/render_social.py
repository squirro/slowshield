"""Render the social cards: the ecosystem pages', and brand/social-preview.svg / .png for all others (dev-only tooling).

    uv run --no-project --with fonttools --with uharfbuzz --with resvg-py python scripts/render_social.py

One 1200 x 630 PNG per page in website/landing/pages, written to website/src/assets/social/<slug>.png and used
as the page's og:image, so a link to /python/ shows a Python card on X, LinkedIn, Slack and the rest. The card
carries the page's headline, the ecosystem's name and tools from its cell on the home page, and the page's
address. Run it again after changing a landing page's headline or the home page's ecosystem cells.
"""

from __future__ import annotations

import html
import importlib.util
import re
from pathlib import Path

import resvg_py

ROOT = Path(__file__).resolve().parents[1]
WEBSITE = ROOT / "website"
OUT = WEBSITE / "src" / "assets" / "social"
W, H, PAD = 1200, 630, 72

_spec = importlib.util.spec_from_file_location("brand_build", ROOT / "brand" / "build.py")
if _spec is None or _spec.loader is None:
    raise SystemExit("can't load brand/build.py")
brand = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(brand)
P = brand.DARK
f, text_path, text_el, mark_body, wordmark = brand.f, brand.text_path, brand.text_el, brand.mark_body, brand.wordmark

HEADLINE_WGHT, HEADLINE_TRACK = 760, -0.03

# The ecosystem's logo, large on the right (brand/ecosystems, from Simple Icons: 24 x 24, one path), in the owner's
# colour, lightened until it stands out from the ground.
LOGOS = {
    "python": ("python.svg", "#3776AB"),
    "javascript": ("javascript.svg", "#F7DF1E"),
    "go": ("go.svg", "#00ADD8"),
    "java": ("apachemaven.svg", "#C71A36"),
    "rust": ("rust.svg", "#e6eafb"),  # black officially: in ink here, not a muddy grey
    "csharp": ("dotnet.svg", "#512BD4"),
    "php": ("php.svg", "#777BB4"),
    "ruby": ("ruby.svg", "#CC342D"),
    "containers": ("docker.svg", "#6172FF"),
}
LOGO = 230  # px, square, centred between the brand row and the rule


def logo(slug: str) -> str:
    """The ecosystem card's logo, on the right between the brand row and the rule."""
    if slug not in LOGOS:
        return ""
    return logo_at(slug, W - PAD - LOGO, 140 + (500 - 140 - LOGO) / 2, LOGO)


def logo_at(slug: str, x: float, y: float, size: float) -> str:
    name, colour = LOGOS[slug]
    svg = (ROOT / "brand" / "ecosystems" / name).read_text(encoding="utf-8")
    d = re.search(r'<path d="([^"]+)"', svg)
    if d is None:
        raise SystemExit(f"brand/ecosystems/{name}: no path")
    colour = colour.lower()
    for t in range(11):  # 0 %, 10 %, … of ink mixed in, until 4.5:1 against the ground
        c = brand.mix(P["ink"], colour, t / 10)
        if brand.contrast(c, P["ground"]) >= 4.5:
            break
    return f'<path fill="{c}" transform="translate({f(x)} {f(y)}) scale({f(size / 24)})" d="{d.group(1)}"/>'


def plain(fragment: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", fragment)).strip()


def cells() -> dict[str, tuple[str, str]]:
    """slug -> (ecosystem name, tools), from the ecosystem cells on the home page."""
    index = (WEBSITE / "src" / "index.html").read_text(encoding="utf-8")
    found = re.findall(
        r'<a class="cell" href="/([a-z]+)/">.*?<h3>(.*?)</h3>.*?<span class="cell-tools">(.*?)</span>', index
    )
    return {slug: (plain(name), plain(tools)) for slug, name, tools in found}


def headline(slug: str) -> list[tuple[str, bool]]:
    """The page's <h1> as words, each marked True when it is inside <em> (set in brand blue)."""
    page = (WEBSITE / "landing" / "pages" / f"{slug}.html").read_text(encoding="utf-8")
    m = re.search(r"<h1>(.*?)</h1>", page, re.S)
    if m is None:
        raise SystemExit(f"{slug}.html: no <h1>")
    words: list[tuple[str, bool]] = []
    for part in re.split(r"(<em>.*?</em>)", m.group(1)):
        em = part.startswith("<em>")
        words.extend((w, em) for w in plain(part).split())
    return words


def width(text: str, size: float) -> float:
    return text_path(text, HEADLINE_WGHT, size, 0, 0, tracking=HEADLINE_TRACK)[1]


def wrap(words: list[tuple[str, bool]], size: float, max_w: float) -> list[list[tuple[str, bool]]]:
    lines: list[list[tuple[str, bool]]] = [[]]
    for word in words:
        trial = " ".join(w for w, _ in [*lines[-1], word])
        if lines[-1] and width(trial, size) > max_w:
            lines.append([word])
        else:
            lines[-1].append(word)
    return lines


def set_line(line: list[tuple[str, bool]], size: float, x: float, y: float) -> str:
    """One headline line, in runs of ink and brand blue."""
    runs: list[tuple[str, bool]] = []
    for word, em in line:
        if runs and runs[-1][1] == em:
            runs[-1] = (f"{runs[-1][0]} {word}", em)
        else:
            runs.append((f" {word}" if runs else word, em))
    out = []
    for text, em in runs:
        d, w = text_path(text, HEADLINE_WGHT, size, x, y, tracking=HEADLINE_TRACK)
        out.append(f'<path fill="{P["brand"] if em else P["ink"]}" d="{d}"/>')
        x += w + size * HEADLINE_TRACK
    return "".join(out)


def card(slug: str, name: str, tools: str) -> str:
    words = headline(slug)
    art = logo(slug)
    max_w = W - 2 * PAD - (LOGO + 56 if art else 0)
    for size in (76, 72, 68, 64, 60, 56):  # the largest size that fits in three lines
        lines = wrap(words, size, max_w)
        if len(lines) <= 3:
            break
    else:
        raise SystemExit(f"{slug}: the headline doesn't fit in three lines")
    # balance the lines: the narrowest measure that still needs no more lines, so no word is left on its own
    lo, hi = max_w / 2, max_w
    while hi - lo > 4:
        mid = (lo + hi) / 2
        lo, hi = (lo, mid) if len(wrap(words, size, mid)) <= len(lines) else (mid, hi)
    lines = wrap(words, size, hi)
    # brand row: the mark and the wordmark on the left, the ecosystem as a pill on the right
    top = (
        f'<g transform="translate({PAD} 52)">{mark_body("mark", "m", fill=P["brand"])}</g>'
        + wordmark(PAD + 80, 98, 36, P)[0]
    )
    _, pill_w = text_el(name, 650, 24, 0, 0, P["brand"])
    pill_x = W - PAD - pill_w - 36
    top += (
        f'<rect x="{f(pill_x)}" y="58" width="{f(pill_w + 36)}" height="50" rx="12" '
        f'fill="{brand.mix(P["brand"], P["ground"], 0.18)}"/>' + text_el(name, 650, 24, pill_x + 18, 91, P["brand"])[0]
    )
    # the headline, centred between the brand row and the rule
    lead = size * 1.1
    block = lead * (len(lines) - 1) + size * 0.74
    first = 140 + (500 - 140 - block) / 2 + size * 0.74
    body = "".join(set_line(line, size, PAD, first + i * lead) for i, line in enumerate(lines))
    # foot: the tools on the left, the page's address on the right
    url, url_w = text_el(f"slowshield.org/{slug}", 600, 26, W - PAD, 578, P["ink"], anchor="end")
    tool_size = 26.0
    while text_path(tools, 500, tool_size, 0, 0)[1] > W - 2 * PAD - url_w - 48:
        tool_size -= 1
    foot = (
        f'<path d="M{PAD} 520 H{W - PAD}" stroke="{P["line"]}" stroke-width="2"/>'
        + text_el(tools, 500, tool_size, PAD, 578, P["muted"])[0]
        + url
    )
    inner = (
        f'<defs><radialGradient id="g" cx="0.12" cy="0.1" r="0.7"><stop offset="0" stop-color="{P["brand"]}" '
        f'stop-opacity=".2"/><stop offset="1" stop-color="{P["brand"]}" stop-opacity="0"/></radialGradient></defs>'
        f'<rect width="{W}" height="{H}" fill="{P["ground"]}"/><rect width="{W}" height="{H}" fill="url(#g)"/>'
        + top + body + foot + art
    )  # fmt: skip
    label = html.escape(f"SlowShield for {name}: " + " ".join(w for w, _ in words), quote=True)
    return brand.svg(inner, W, H, label)


def home_headline() -> list[list[tuple[str, bool]]]:
    """The home page's first headline (the one shown without JavaScript), as lines of words; True inside <em>."""
    index = (WEBSITE / "src" / "index.html").read_text(encoding="utf-8")
    m = re.search(r"<span data-hl[^>]*>(.*?)</span>", index, re.S)
    if m is None:
        raise SystemExit("src/index.html: no data-hl headline")
    markup = re.sub(r'<br class="br-sm">', "", m.group(1))  # phone-only breaks
    lines: list[list[tuple[str, bool]]] = []
    em = False
    for line in markup.split("<br>"):
        words: list[tuple[str, bool]] = []
        for part in re.split(r"(</?em>)", line):
            if part in ("<em>", "</em>"):
                em = part == "<em>"
            else:
                words.extend((w, em) for w in plain(part).split())
        lines.append(words)
    return lines


def home_card() -> str:
    """The card of the home page, the guide and every other page (1280 x 640, also GitHub's social preview): the
    home page's headline, and the nine ecosystems' logos."""
    w, h, pad = 1280, 640, 80
    lines = home_headline()
    grid, cell, gap = 3, 76, 30
    side = grid * cell + (grid - 1) * gap
    max_w = w - 2 * pad - side - 72
    size = 100.0
    while max(width(" ".join(word for word, _ in line), size) for line in lines) > max_w:
        size -= 1
    top = (
        f'<g transform="translate({pad} 56)">{mark_body("mark", "m", fill=P["brand"])}</g>'
        + wordmark(pad + 80, 102, 36, P)[0]
    )
    pill = "Open source · Self-hosted"
    _, pill_w = text_el(pill, 650, 24, 0, 0, P["brand"])
    pill_x = w - pad - pill_w - 36
    top += (
        f'<rect x="{f(pill_x)}" y="62" width="{f(pill_w + 36)}" height="50" rx="12" '
        f'fill="{brand.mix(P["brand"], P["ground"], 0.18)}"/>' + text_el(pill, 650, 24, pill_x + 18, 95, P["brand"])[0]
    )
    lead = size * 1.08
    block = lead * (len(lines) - 1) + size * 0.74
    first = 150 + (530 - 150 - block) / 2 + size * 0.74
    body = "".join(set_line(line, size, pad, first + i * lead) for i, line in enumerate(lines))
    gx, gy = w - pad - side, 150 + (530 - 150 - side) / 2
    art = "".join(
        logo_at(slug, gx + (i % grid) * (cell + gap), gy + (i // grid) * (cell + gap), cell)
        for i, slug in enumerate(LOGOS)
    )
    foot = (
        f'<path d="M{pad} 540 H{w - pad}" stroke="{P["line"]}" stroke-width="2"/>'
        + text_el(brand.TAGLINE, 500, 28, pad, 598, P["muted"])[0]
        + text_el("slowshield.org", 600, 28, w - pad, 598, P["ink"], anchor="end")[0]
    )
    inner = (
        f'<defs><radialGradient id="g" cx="0.12" cy="0.1" r="0.7"><stop offset="0" stop-color="{P["brand"]}" '
        f'stop-opacity=".2"/><stop offset="1" stop-color="{P["brand"]}" stop-opacity="0"/></radialGradient></defs>'
        f'<rect width="{w}" height="{h}" fill="{P["ground"]}"/><rect width="{w}" height="{h}" fill="url(#g)"/>'
        + top + body + art + foot
    )  # fmt: skip
    headline = " ".join(word for line in lines for word, _ in line)
    return brand.svg(inner, w, h, html.escape(f"SlowShield: {headline}", quote=True))


def main() -> None:
    svg = home_card()
    (ROOT / "brand" / "social-preview.svg").write_text(svg, encoding="utf-8")
    png = resvg_py.svg_to_bytes(svg_string=svg, width=1280, height=640)
    (ROOT / "brand" / "png" / "social-preview.png").write_bytes(bytes(png))
    OUT.mkdir(parents=True, exist_ok=True)
    pages = sorted(p.stem for p in (WEBSITE / "landing" / "pages").glob("*.html"))
    info = cells()
    for slug in pages:
        if slug not in info:
            raise SystemExit(f"{slug}: no ecosystem cell links to /{slug}/ on the home page")
        svg = card(slug, *info[slug])
        png = resvg_py.svg_to_bytes(svg_string=svg, width=W, height=H)
        (OUT / f"{slug}.png").write_bytes(bytes(png))
    print("rendered:", ", ".join(f"{s}.png" for s in pages))


if __name__ == "__main__":
    main()

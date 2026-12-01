#!/usr/bin/env python3
"""Generate Light/Dark Integrity Harness SVG showcase assets for neon-studio.

Zero external dependencies (Python stdlib only). Produces valid, accessible XML SVGs
adhering to the BlackBadHope Integrity Harness Signature Design System.
"""

from __future__ import annotations

from pathlib import Path
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape

OUT_DIR = Path(__file__).resolve().parent

SANS = "ui-sans-serif, system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif"
MONO = "ui-monospace, 'Cascadia Code', 'JetBrains Mono', 'Fira Code', SFMono-Regular, Menlo, Consolas, monospace"

THEMES = {
    "dark": {
        "bg0": "#090D13",
        "bg1": "#0D1726",
        "bg2": "#1A102B",
        "surface": "#10141C",
        "surface_alt": "#131822",
        "term_bg": "#0B0E14",
        "term_bar": "#141826",
        "dot": "#1E293B",
        "dot_op": "0.65",
        "frame": "#263042",
        "border": "#222A38",
        "border_hi": "#353E56",
        "text": "#E6EDF5",
        "title": "#F8FAFC",
        "muted": "#8B97A8",
        "dim": "#5C6778",
        "pill_bg": "#151628",
        "pill_stroke": "#2E2C4D",
        "accent": "#A78BFA",
        "accent2": "#06B6D4",
        "mint": "#2DD4A8",
        "amber": "#F0B429",
        "accent_soft": "#24193D",
        "accent2_soft": "#0B2933",
        "arrow": "#A78BFA",
        "term_text": "#E6EDF5",
        "term_muted": "#8B97A8",
        "term_prompt": "#A78BFA",
        "term_ok": "#2DD4A8",
        "term_cyan": "#06B6D4",
    },
    "light": {
        "bg0": "#FFFFFF",
        "bg1": "#F6F9FC",
        "bg2": "#F3EEFF",
        "surface": "#FFFFFF",
        "surface_alt": "#F8FAFC",
        "term_bg": "#0F172A",
        "term_bar": "#1E293B",
        "dot": "#CBD5E1",
        "dot_op": "0.55",
        "frame": "#D0D7DE",
        "border": "#D8E0EA",
        "border_hi": "#C0C8DC",
        "text": "#0F172A",
        "title": "#0F172A",
        "muted": "#475569",
        "dim": "#64748B",
        "pill_bg": "#F5F3FF",
        "pill_stroke": "#DDD6FE",
        "accent": "#7C3AED",
        "accent2": "#0891B2",
        "mint": "#0D9488",
        "amber": "#B45309",
        "accent_soft": "#EDE9FE",
        "accent2_soft": "#E0F7FA",
        "arrow": "#7C3AED",
        "term_text": "#E2E8F0",
        "term_muted": "#94A3B8",
        "term_prompt": "#A78BFA",
        "term_ok": "#2DD4A8",
        "term_cyan": "#22D3EE",
    },
}


def est_w(text: str, size: float, mono: bool = False) -> float:
    return len(text) * size * (0.62 if mono else 0.56)


def pill(
    x: float,
    y: float,
    text: str,
    *,
    bg: str,
    stroke: str,
    fg: str,
    font_size: float = 12,
    height: float = 28,
    mono: bool = True,
    dot_color: str | None = None,
) -> tuple[str, float]:
    pad_x = 14
    dot_w = 14 if dot_color else 0
    w = max(80, round(est_w(text, font_size, mono=mono) + pad_x * 2 + dot_w))
    ff = MONO if mono else SANS
    tx = x + pad_x + dot_w
    ty = y + height / 2 + font_size * 0.35
    parts = [
        f'<rect x="{x}" y="{y}" width="{w}" height="{height}" rx="{height / 2:.1f}" '
        f'fill="{bg}" stroke="{stroke}" stroke-width="1"/>'
    ]
    if dot_color:
        parts.append(f'<circle cx="{x + pad_x + 4}" cy="{y + height / 2:.1f}" r="3.5" fill="{dot_color}"/>')
    parts.append(
        f'<text x="{tx}" y="{ty:.1f}" fill="{fg}" font-family="{ff}" '
        f'font-size="{font_size}" font-weight="600">{escape(text)}</text>'
    )
    return "\n  ".join(parts), w


def build_banner(mode: str) -> str:
    t = THEMES[mode]
    glow_op = "0.28" if mode == "dark" else "0.14"

    stats = [
        ("Python 3.10+ · 0 core deps", t["accent"]),
        ("127.0.0.1 · 0 telemetry", t["mint"]),
        ("CAS Patch + GO-Gate", t["accent2"]),
        ("MIT · Win / Linux / macOS", t["amber"]),
    ]
    pill_nodes: list[str] = []
    px = 290.0
    for label, dot in stats:
        svg_p, pw = pill(
            px,
            258,
            label,
            bg=t["pill_bg"],
            stroke=t["pill_stroke"],
            fg=t["text"],
            font_size=11.5,
            height=30,
            mono=True,
            dot_color=dot,
        )
        pill_nodes.append(svg_p)
        px += pw + 10

    eyebrow_svg, _ = pill(
        290,
        54,
        "INTEGRITY HARNESS · UNIFIED GEMINI HARNESS PACK",
        bg=t["accent_soft"],
        stroke=t["accent"],
        fg=t["accent"],
        font_size=11.5,
        height=26,
        mono=True,
    )
    ver_svg, _ = pill(
        594,
        104,
        "v0.3.0 · MIT",
        bg=t["accent2_soft"],
        stroke=t["accent2"],
        fg=t["accent2"],
        font_size=12,
        height=28,
        mono=True,
    )

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 340" width="1280" height="340" role="img" aria-labelledby="title desc">
  <title id="title">Neon Studio v0.3.0 — Unified Fail-Closed Local Gemini Harness Pack</title>
  <desc id="desc">Signature Integrity Harness banner for neon-studio featuring the 4-Arc Integrity Crest, multi-stage cross-review prism and CAS patch rail centerpiece, and verified runtime specs.</desc>
  <defs>
    <linearGradient id="hero" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="{t["bg0"]}"/>
      <stop offset="55%" stop-color="{t["bg1"]}"/>
      <stop offset="100%" stop-color="{t["bg2"]}"/>
    </linearGradient>
    <radialGradient id="crestGlow" cx="50%" cy="50%" r="50%">
      <stop offset="0%" stop-color="{t["accent"]}" stop-opacity="{glow_op}"/>
      <stop offset="100%" stop-color="{t["accent"]}" stop-opacity="0"/>
    </radialGradient>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1.05" fill="{t["dot"]}" opacity="{t["dot_op"]}"/>
    </pattern>
  </defs>

  <rect x="1" y="1" width="1278" height="338" rx="18" fill="url(#hero)" stroke="{t["frame"]}" stroke-width="1.2"/>
  <rect x="2" y="2" width="1276" height="336" rx="17" fill="url(#dots)"/>

  <!-- 4-Arc Integrity Crest (cx=146, cy=170) -->
  <circle cx="146" cy="170" r="112" fill="url(#crestGlow)"/>
  <circle cx="146" cy="170" r="80" fill="none" stroke="{t["border_hi"]}" stroke-width="1.4" stroke-dasharray="3 5"/>

  <!-- 4 rounded quarter-arcs (r=68) -->
  <path d="M 157.8 103.0 A 68 68 0 0 1 213.0 158.2" fill="none" stroke="#58A6FF" stroke-width="11" stroke-linecap="round" opacity="0.88"/>
  <path d="M 213.0 181.8 A 68 68 0 0 1 157.8 237.0" fill="none" stroke="#F0B429" stroke-width="11" stroke-linecap="round" opacity="0.88"/>
  <!-- Bottom-Left: Neon Violet (highlighted) -->
  <path d="M 134.2 237.0 A 68 68 0 0 1 79.0 181.8" fill="none" stroke="#A78BFA" stroke-width="13" stroke-linecap="round"/>
  <path d="M 79.0 158.2 A 68 68 0 0 1 134.2 103.0" fill="none" stroke="#2DD4A8" stroke-width="11" stroke-linecap="round" opacity="0.9"/>

  <!-- Centerpiece: Multi-stage cross-review prism + CAS patch rail -->
  <circle cx="146" cy="170" r="46" fill="{t["surface"]}" stroke="{t["border_hi"]}" stroke-width="1.2"/>
  <!-- Cross-review prism triangle -->
  <polygon points="146,136 175,184 117,184" fill="{t["accent_soft"]}" stroke="{t["accent"]}" stroke-width="2.2" stroke-linejoin="round"/>
  <!-- 3 refracted review rays -->
  <line x1="146" y1="136" x2="146" y2="184" stroke="{t["accent2"]}" stroke-width="1.5" opacity="0.85"/>
  <line x1="133" y1="162" x2="173" y2="162" stroke="{t["accent2"]}" stroke-width="1.5" opacity="0.7"/>
  <!-- Atomic CAS patch rail beneath prism -->
  <line x1="117" y1="197" x2="175" y2="197" stroke="{t["accent2"]}" stroke-width="2.2" stroke-linecap="round"/>
  <circle cx="123" cy="197" r="3.8" fill="{t["accent"]}"/>
  <circle cx="146" cy="197" r="4.2" fill="{t["accent2"]}"/>
  <circle cx="169" cy="197" r="3.8" fill="{t["mint"]}"/>

  <!-- Right content column -->
  {eyebrow_svg}
  <text x="290" y="136" fill="{t["title"]}" font-family="{SANS}" font-size="46" font-weight="800" letter-spacing="-0.8">neon-studio</text>
  {ver_svg}

  <text x="290" y="182" fill="{t["muted"]}" font-family="{SANS}" font-size="18" font-weight="500">Fail-closed local harness for Gemini: Official Gemini API / CLI by default (zero ToS risk)</text>
  <text x="290" y="210" fill="{t["muted"]}" font-family="{SANS}" font-size="18" font-weight="500">+ optional Web Ultra Ghost Chrome, CAS edits, Scoped GO-Gate, and P0 SHA-256 ledger.</text>

  <line x1="290" y1="238" x2="1220" y2="238" stroke="{t["border"]}" stroke-width="1"/>
  {"".join(pill_nodes)}
</svg>
'''


def build_architecture(mode: str) -> str:
    t = THEMES[mode]
    boxes = [
        {
            "step": "01 · WORKSPACE JAIL",
            "title": "Local Repo",
            "accent": t["accent"],
            "lines": [
                "Fail-closed root path jail",
                "Blocks .. &amp; symlink escape",
                "Blocks .env, .ssh, .pem",
                "Blocks UNC &amp; NTFS ADS",
            ],
            "footer": "127.0.0.1 loopback",
        },
        {
            "step": "02 · PRE-FLIGHT GUARD",
            "title": "Scrubber + Policy",
            "accent": t["accent2"],
            "lines": [
                "Secret scan before send",
                "API keys, tokens, DB URIs",
                "4-level Killswitch gate",
                "Evidence Gate SHA cache",
            ],
            "footer": "Fail-closed egress",
        },
        {
            "step": "03 · GEMINI DRIVERS",
            "title": "API / CLI or Web",
            "accent": t["accent"],
            "lines": [
                "Default: Official API/CLI",
                "Zero ToS risk in CI/prod",
                "Optional [web] Ghost UI",
                "Isolated sandbox profile",
            ],
            "footer": "--backend auto|api|cli|web",
        },
        {
            "step": "04 · ATOMIC MUTATION",
            "title": "CAS + GO-Gate",
            "accent": t["mint"],
            "lines": [
                "expected_sha256 patches",
                "1-click .bak rollback",
                "Scoped GO approvals",
                "Instant 1-click revoke",
            ],
            "footer": "Zero blind overwrites",
        },
        {
            "step": "05 · REVIEW &amp; LEDGER",
            "title": "3-Stage Swarm",
            "accent": t["amber"],
            "lines": [
                "3-stage cross-review",
                "Zero-LLM liveness beat",
                "Uroboros T0 Audit",
                "SHA-256 P0 ledger + MCP",
            ],
            "footer": "verify-ledger PASS",
        },
    ]

    box_w = 218
    gap = 30
    start_x = 34
    box_y = 92
    box_h = 248

    cards_svg: list[str] = []
    arrows_svg: list[str] = []

    for i, b in enumerate(boxes):
        x = start_x + i * (box_w + gap)
        cards_svg.append(
            f'<rect x="{x}" y="{box_y}" width="{box_w}" height="{box_h}" rx="12" '
            f'fill="{t["surface"]}" stroke="{t["border_hi"]}" stroke-width="1.2"/>'
        )
        cards_svg.append(
            f'<rect x="{x + 14}" y="{box_y + 12}" width="{box_w - 28}" height="3" rx="1.5" fill="{b["accent"]}"/>'
        )
        cards_svg.append(
            f'<text x="{x + 18}" y="{box_y + 38}" fill="{b["accent"]}" font-family="{MONO}" '
            f'font-size="11" font-weight="700">{b["step"]}</text>'
        )
        cards_svg.append(
            f'<text x="{x + 18}" y="{box_y + 64}" fill="{t["title"]}" font-family="{SANS}" '
            f'font-size="17" font-weight="700">{b["title"]}</text>'
        )
        cards_svg.append(
            f'<line x1="{x + 18}" y1="{box_y + 78}" x2="{x + box_w - 18}" y2="{box_y + 78}" '
            f'stroke="{t["border"]}" stroke-width="1"/>'
        )
        ly = box_y + 104
        for line in b["lines"]:
            cards_svg.append(
                f'<text x="{x + 18}" y="{ly}" fill="{t["muted"]}" font-family="{SANS}" '
                f'font-size="12.5">{line}</text>'
            )
            ly += 25
        cards_svg.append(
            f'<rect x="{x + 14}" y="{box_y + box_h - 40}" width="{box_w - 28}" height="26" rx="6" '
            f'fill="{t["pill_bg"]}" stroke="{t["border"]}" stroke-width="1"/>'
        )
        cards_svg.append(
            f'<text x="{x + box_w / 2:.1f}" y="{box_y + box_h - 23}" text-anchor="middle" '
            f'fill="{t["text"]}" font-family="{MONO}" font-size="11" font-weight="600">{escape(b["footer"])}</text>'
        )

        if i < len(boxes) - 1:
            ax1 = x + box_w + 2
            ax2 = x + box_w + gap - 4
            ay = box_y + box_h / 2
            arrows_svg.append(
                f'<line x1="{ax1}" y1="{ay:.1f}" x2="{ax2}" y2="{ay:.1f}" '
                f'stroke="{t["arrow"]}" stroke-width="2" marker-end="url(#arrowhead)"/>'
            )

    invariants = [
        ("Zero external CDN · Rotating CSP nonces", t["accent"]),
        ("Per-process 256-bit X-Neon-CSRF", t["accent2"]),
        ("Built-in stdio MCP server (neon-studio mcp)", t["mint"]),
        ("Opt-in Ed25519 Cloud Witness", t["amber"]),
    ]
    inv_nodes: list[str] = []
    ix = 34.0
    for text, dot in invariants:
        p_svg, pw = pill(
            ix,
            372,
            text,
            bg=t["pill_bg"],
            stroke=t["pill_stroke"],
            fg=t["text"],
            font_size=11.5,
            height=28,
            mono=True,
            dot_color=dot,
        )
        inv_nodes.append(p_svg)
        ix += pw + 12

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 440" width="1280" height="440" role="img" aria-labelledby="title desc">
  <title id="title">Neon Studio Fail-Closed Execution &amp; Cross-Review Architecture</title>
  <desc id="desc">Five-stage architecture flow from local workspace jail through secret scrubber and fail-closed policy, official Gemini API/CLI or optional Web session, atomic CAS patch engine with GO-Gate, to 3-stage cross-review and SHA-256 P0 ledger.</desc>
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="{t["bg0"]}"/>
      <stop offset="55%" stop-color="{t["bg1"]}"/>
      <stop offset="100%" stop-color="{t["bg2"]}"/>
    </linearGradient>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1.05" fill="{t["dot"]}" opacity="{t["dot_op"]}"/>
    </pattern>
    <marker id="arrowhead" markerWidth="10" markerHeight="7" refX="8" refY="3.5" orient="auto">
      <polygon points="0 0, 10 3.5, 0 7" fill="{t["arrow"]}"/>
    </marker>
  </defs>

  <rect x="1" y="1" width="1278" height="438" rx="18" fill="url(#bg)" stroke="{t["frame"]}" stroke-width="1.2"/>
  <rect x="2" y="2" width="1276" height="436" rx="17" fill="url(#dots)"/>

  <text x="36" y="44" fill="{t["accent"]}" font-family="{MONO}" font-size="12" font-weight="700" letter-spacing="1.4">FAIL-CLOSED GEMINI HARNESS &amp; CAS PATCH PIPELINE</text>
  <text x="36" y="72" fill="{t["title"]}" font-family="{SANS}" font-size="22" font-weight="700">Workspace Jail → Secret Scrubber → Official API / CLI → Atomic CAS + 3-Stage Review</text>

  {"".join(cards_svg)}
  {"".join(arrows_svg)}

  <line x1="34" y1="356" x2="1246" y2="356" stroke="{t["border"]}" stroke-width="1"/>
  {"".join(inv_nodes)}
</svg>
'''


def build_demo(mode: str) -> str:
    t = THEMES[mode]
    lines = [
        ("$ ", "neon-studio doctor", t["term_prompt"], t["term_text"]),
        ("  ", "Neon Studio Doctor v0.3.0", t["term_cyan"], t["term_cyan"]),
        ("  ", "  Python >=3.10 : PASS (3.12.10)", t["term_muted"], t["term_ok"]),
        ("  ", "  Gemini API   : ready (SDK=google-genai / urllib REST) · Gemini CLI: optional", t["term_muted"], t["term_text"]),
        ("  ", "  Playwright   : PASS · Ghost Mode: supported (Windows / Linux / macOS)", t["term_muted"], t["term_ok"]),
        ("  ", "  Sandbox      : PASS (win32) · Killswitch: OPEN (halted=False)", t["term_muted"], t["term_ok"]),
        ("  ", "  Evidence Gate: 0 cached records · P0 Ledger: PASS (0 events)", t["term_muted"], t["term_ok"]),
        ("  ", "  Cloud Witness: disabled (Pro/Team opt-in, zero telemetry by default)", t["term_muted"], t["term_muted"]),
        ("", "", t["term_muted"], t["term_muted"]),
        ("$ ", "neon-studio killswitch status", t["term_prompt"], t["term_text"]),
        ("  ", "Killswitch [status]: posture=OPEN halted=False", t["term_ok"], t["term_ok"]),
    ]

    term_rows: list[str] = []
    y = 114
    for prefix, body, c_pre, c_body in lines:
        if not prefix and not body:
            y += 14
            continue
        term_rows.append(
            f'<text x="58" y="{y}" font-family="{MONO}" font-size="13.5">'
            f'<tspan fill="{c_pre}" font-weight="700">{escape(prefix)}</tspan>'
            f'<tspan fill="{c_body}">{escape(body)}</tspan></text>'
        )
        y += 23

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 380" width="1280" height="380" role="img" aria-labelledby="title desc">
  <title id="title">Neon Studio Verified CLI Doctor &amp; Killswitch Output</title>
  <desc id="desc">Terminal window showing live output of neon-studio doctor and neon-studio killswitch status on Python 3.12.</desc>
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="{t["bg0"]}"/>
      <stop offset="55%" stop-color="{t["bg1"]}"/>
      <stop offset="100%" stop-color="{t["bg2"]}"/>
    </linearGradient>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse">
      <circle cx="2" cy="2" r="1.05" fill="{t["dot"]}" opacity="{t["dot_op"]}"/>
    </pattern>
  </defs>

  <rect x="1" y="1" width="1278" height="378" rx="18" fill="url(#bg)" stroke="{t["frame"]}" stroke-width="1.2"/>
  <rect x="2" y="2" width="1276" height="376" rx="17" fill="url(#dots)"/>

  <rect x="34" y="26" width="1212" height="328" rx="12" fill="{t["term_bg"]}" stroke="{t["border_hi"]}" stroke-width="1.2"/>
  <path d="M 34 38 A 12 12 0 0 1 46 26 L 1234 26 A 12 12 0 0 1 1246 38 L 1246 66 L 34 66 Z" fill="{t["term_bar"]}"/>
  <line x1="34" y1="66" x2="1246" y2="66" stroke="#263042" stroke-width="1"/>

  <circle cx="58" cy="46" r="5.5" fill="#EF4444"/>
  <circle cx="78" cy="46" r="5.5" fill="#F0B429"/>
  <circle cx="98" cy="46" r="5.5" fill="#2DD4A8"/>

  <text x="640" y="50" text-anchor="middle" fill="#94A3B8" font-family="{MONO}" font-size="12" font-weight="600">neon-studio — local loopback harness diagnostics (127.0.0.1:18955)</text>

  {"".join(term_rows)}
</svg>
'''


def build_badge(label: str, value: str, color: str) -> str:
    lw = round(est_w(label, 11.5, mono=False) + 18)
    vw = round(est_w(value, 11.5, mono=False) + 20)
    total = lw + vw
    return f'''<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="22" viewBox="0 0 {total} 22" role="img" aria-labelledby="title desc">
  <title id="title">{escape(label)}: {escape(value)}</title>
  <desc id="desc">Status badge showing {escape(label)} is {escape(value)}.</desc>
  <clipPath id="r"><rect width="{total}" height="22" rx="5" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="{lw}" height="22" fill="#1E293B"/>
    <rect x="{lw}" width="{vw}" height="22" fill="{color}"/>
  </g>
  <g font-family="{SANS}" font-size="11.5" font-weight="600" text-anchor="middle">
    <text x="{lw / 2:.1f}" y="15" fill="#E2E8F0">{escape(label)}</text>
    <text x="{lw + vw / 2:.1f}" y="15" fill="#0B0F17">{escape(value)}</text>
  </g>
</svg>
'''


def main() -> None:
    files = {
        "banner-dark.svg": build_banner("dark"),
        "banner-light.svg": build_banner("light"),
        "architecture-dark.svg": build_architecture("dark"),
        "architecture-light.svg": build_architecture("light"),
        "demo-dark.svg": build_demo("dark"),
        "demo-light.svg": build_demo("light"),
        "badge-version.svg": build_badge("version", "v0.3.0", "#A78BFA"),
        "badge-python.svg": build_badge("python", "3.10+ · 0 core deps", "#06B6D4"),
        "badge-security.svg": build_badge("network", "127.0.0.1 · 0 telemetry", "#2DD4A8"),
        "badge-platforms.svg": build_badge("platforms", "Windows · macOS · Linux", "#94A3B8"),
        "badge-license.svg": build_badge("license", "MIT", "#2DD4A8"),
    }
    for name, content in files.items():
        path = OUT_DIR / name
        path.write_text(content, encoding="utf-8", newline="\n")
        ET.parse(path)
        print(f"OK {path.name} ({len(content)} bytes)")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Generate Integrity Technical Monograph SVG assets for neon-studio.

Signature Accent: Electric Violet (#a371f7 Dark / #8250df Light).
Zero external fonts, zero remote URLs, strict GitHub CSP safety.
"""

from __future__ import annotations

from html import escape
from pathlib import Path

ASSETS_DIR = Path(__file__).resolve().parent

FONT_SANS = '-apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif'
FONT_MONO = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'

THEMES = {
    "dark": {
        "canvas": "#0d1117",
        "surface": "#161b22",
        "elevated": "#1c2128",
        "border": "#30363d",
        "text_primary": "#f0f6fc",
        "text_secondary": "#9198a1",
        "text_muted": "#6e7681",
        "grid_dot": "#21262d",
        "grid_opacity": "0.45",
        "accent": "#a371f7",
        "accent_fill": "rgba(163,113,247,0.13)",
        "accent_border": "rgba(163,113,247,0.40)",
        "pass_text": "#3fb950",
        "pass_fill": "rgba(63,185,80,0.12)",
        "pass_border": "rgba(63,185,80,0.35)",
        "block_text": "#f85149",
        "block_fill": "rgba(248,81,73,0.12)",
        "block_border": "rgba(248,81,73,0.35)",
    },
    "light": {
        "canvas": "#ffffff",
        "surface": "#f6f8fa",
        "elevated": "#ffffff",
        "border": "#d0d7de",
        "text_primary": "#1f2328",
        "text_secondary": "#59636e",
        "text_muted": "#6e7781",
        "grid_dot": "#e6ebf1",
        "grid_opacity": "0.65",
        "accent": "#8250df",
        "accent_fill": "#fbefff",
        "accent_border": "#d2a8ff",
        "pass_text": "#1a7f37",
        "pass_fill": "#dafbe1",
        "pass_border": "#82e596",
        "block_text": "#cf222e",
        "block_fill": "#ffebe9",
        "block_border": "#ffaba8",
    },
}


def dot_grid_defs(pid: str, t: dict[str, str]) -> str:
    return (
        f'<pattern id="{pid}" width="20" height="20" patternUnits="userSpaceOnUse">'
        f'<circle cx="2" cy="2" r="1" fill="{t["grid_dot"]}" opacity="{t["grid_opacity"]}"/>'
        f"</pattern>"
    )


def neon_mark(x: int, y: int, size: int, t: dict[str, str]) -> str:
    """Crisp 1.5px-stroke Electric Violet hexagonal gate/prism vector mark."""
    s = size
    cx = s / 2
    cy = s / 2
    return f"""
  <g transform="translate({x},{y})">
    <rect width="{s}" height="{s}" rx="12" fill="{t["accent_fill"]}" stroke="{t["accent_border"]}" stroke-width="1"/>
    <polygon points="{cx:.1f},10 {s - 11},18 {s - 11},{s - 18} {cx:.1f},{s - 10} 11,{s - 18} 11,18"
             fill="none" stroke="{t["accent"]}" stroke-width="1.7" stroke-linejoin="round"/>
    <polyline points="18,{cy + 1:.1f} {cx - 2:.1f},{cy + 6:.1f} {s - 16},{cy - 5:.1f}"
              fill="none" stroke="{t["accent"]}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
  </g>"""


def pill(
    x: float,
    y: float,
    w: float,
    h: float,
    label: str,
    fill: str,
    border: str,
    text_color: str,
    font_size: float = 11.5,
    mono: bool = True,
) -> str:
    ff = FONT_MONO if mono else FONT_SANS
    ty = y + h / 2 + font_size * 0.34
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" '
        f'fill="{fill}" stroke="{border}" stroke-width="1"/>'
        f'<text x="{x + w / 2:.1f}" y="{ty:.1f}" text-anchor="middle" '
        f'font-family=\'{ff}\' font-size="{font_size}" font-weight="600" '
        f'fill="{text_color}">{escape(label)}</text>'
    )


def build_architecture(theme_name: str) -> str:
    """Spacious 2-row 5-stage fail-closed architecture (3 top -> 2 bottom)."""
    t = THEMES[theme_name]
    pid = f"dots-arch-{theme_name}"
    aid = f"arrow-arch-{theme_name}"

    def stage_card(
        x: int,
        y: int,
        w: int,
        h: int,
        num: str,
        title: str,
        bullets: list[str],
        highlight: bool = False,
        tag: tuple[str, str, str, str] | None = None,
    ) -> str:
        border = t["accent_border"] if highlight else t["border"]
        num_fill = t["accent_fill"] if highlight else t["elevated"]
        num_border = t["accent_border"] if highlight else t["border"]
        num_text = t["accent"] if highlight else t["text_secondary"]
        out = [
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{t["surface"]}" stroke="{border}" stroke-width="1"/>',
            pill(x + 16, y + 14, 34, 22, num, num_fill, num_border, num_text, 11.5),
            f'<text x="{x + 60}" y="{y + 30}" font-family=\'{FONT_SANS}\' font-size="14.5" font-weight="600" fill="{t["text_primary"]}">{escape(title)}</text>',
            f'<line x1="{x + 16}" y1="{y + 46}" x2="{x + w - 16}" y2="{y + 46}" stroke="{t["border"]}" stroke-width="1"/>',
        ]
        if tag:
            lbl, bf, bb, bt = tag
            tw = max(72, len(lbl) * 7 + 16)
            out.append(pill(x + w - 16 - tw, y + 14, tw, 22, lbl, bf, bb, bt, 11.5))

        by = y + 70
        for b in bullets:
            out.append(
                f'<circle cx="{x + 22}" cy="{by - 4}" r="2.2" fill="{t["accent"] if highlight else t["text_muted"]}"/>'
                f'<text x="{x + 32}" y="{by}" font-family=\'{FONT_SANS}\' font-size="12.5" fill="{t["text_secondary"]}">{escape(b)}</text>'
            )
            by += 26
        return "\n  ".join(out)

    # Row 1: y=102, h=164, 3 cards (w=336, gap=40 -> x=36, 412, 788)
    s1 = stage_card(
        36, 102, 336, 164, "01", "Workspace Jail",
        [
            "Blocks .. traversal, symlink & UNC escapes",
            "Protects .env, .ssh, .aws, .pem, .key",
            "127.0.0.1 loopback + X-Neon-CSRF + CSP",
        ],
    )
    s2 = stage_card(
        412, 102, 336, 164, "02", "Secret Scrubber & Policy",
        [
            "Scans prompts, files, uploads & shell I/O",
            "Blocks API keys, DB URIs & PEM keys",
            "Killswitch: OPEN / READ_ONLY / KILL",
        ],
    )
    s3 = stage_card(
        788, 102, 336, 164, "03", "Gemini Drivers",
        [
            "Default: Official Gemini API & CLI",
            "Optional [web]: sandboxed Ghost Chrome",
            "Built-in stdio MCP (neon-studio mcp)",
        ],
    )

    # Row 2: y=306, h=164, 2 wide cards (w=524, gap=40 -> x=36, 600)
    s4 = stage_card(
        36, 306, 524, 164, "04", "Atomic CAS + Scoped GO-Gate",
        [
            "Compare-And-Swap (expected_sha256) on create / patch / write / rename / delete",
            "Scoped GO approvals (once, turn_files, session_files 15m TTL) + 1-click revoke",
            "Automatic .bak snapshots with deterministic 1-click rollback on any patch",
        ],
        highlight=True,
        tag=("FAIL-CLOSED", t["accent_fill"], t["accent_border"], t["accent"]),
    )
    s5 = stage_card(
        600, 306, 524, 164, "05", "3-Stage Swarm Review & P0 Ledger",
        [
            "Orthogonal 3-stage cross-review + zero-LLM deterministic liveness heartbeat",
            "SHA-256 hash-chained OS-locked P0 audit ledger (neon-studio verify-ledger)",
            "Evidence Gate PASS cache · Uroboros T0 Audit · opt-in Ed25519 Cloud Witness",
        ],
        tag=("SHA-256 CHAIN", t["pass_fill"], t["pass_border"], t["pass_text"]),
    )

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 524" role="img" aria-label="Neon Studio Fail-Closed Local Gemini Harness Architecture">
  <title>Neon Studio — Fail-Closed Local Gemini Harness Architecture</title>
  <desc>Five-stage fail-closed architecture in a two-row flow: Workspace Jail, Secret Scrubber and Policy, Gemini Drivers, Atomic CAS and GO-Gate, and 3-Stage Swarm Review and P0 Ledger.</desc>
  <defs>
    {dot_grid_defs(pid, t)}
    <marker id="{aid}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="{t["accent"]}"/>
    </marker>
  </defs>

  <rect x="0.5" y="0.5" width="1159" height="523" rx="16" fill="{t["canvas"]}" stroke="{t["border"]}" stroke-width="1"/>
  <rect x="1" y="1" width="1158" height="522" rx="15" fill="url(#{pid})"/>

  <text x="36" y="48" font-family='{FONT_SANS}' font-size="22" font-weight="700" letter-spacing="-0.02em" fill="{t["text_primary"]}">Fail-Closed Local Gemini Harness</text>
  <text x="36" y="72" font-family='{FONT_SANS}' font-size="13.5" fill="{t["text_secondary"]}">127.0.0.1 loopback · Official Gemini API / CLI default · Atomic CAS + GO-Gate · SHA-256 P0 Ledger.</text>
  {pill(972, 30, 152, 26, "v0.3.0 · 0 telemetry", t["accent_fill"], t["accent_border"], t["accent"], 11.5)}

  {s1}
  {s2}
  {s3}

  <!-- Row 1 horizontal connectors -->
  <line x1="374" y1="184" x2="408" y2="184" stroke="{t["accent"]}" stroke-width="1.8" marker-end="url(#{aid})"/>
  <line x1="750" y1="184" x2="784" y2="184" stroke="{t["accent"]}" stroke-width="1.8" marker-end="url(#{aid})"/>

  <!-- Inter-row orthogonal connector (Stage 03 -> Stage 04) -->
  <path d="M 956 268 L 956 286 L 298 286 L 298 302" fill="none" stroke="{t["accent"]}" stroke-width="1.8" stroke-linejoin="round" marker-end="url(#{aid})"/>

  {s4}
  {s5}

  <!-- Row 2 horizontal connector -->
  <line x1="562" y1="388" x2="596" y2="388" stroke="{t["accent"]}" stroke-width="1.8" marker-end="url(#{aid})"/>

  <rect x="36" y="482" width="1088" height="28" rx="6" fill="{t["surface"]}" stroke="{t["border"]}" stroke-width="1"/>
  <text x="580" y="500" text-anchor="middle" font-family='{FONT_MONO}' font-size="11.5" fill="{t["text_secondary"]}">Python 3.10+ (0 core deps) · MIT · 127.0.0.1 loopback · X-Neon-CSRF · opt-in Ed25519 Cloud Witness</text>
</svg>
"""


def build_demo(theme_name: str) -> str:
    t = THEMES[theme_name]
    pid = f"dots-demo-{theme_name}"

    term_lines = [
        ("$ neon-studio doctor", t["accent"], "700"),
        ("Neon Studio Doctor v0.3.0", t["text_primary"], "700"),
        ("  Python >=3.10 : PASS (3.12.10) · 0 core deps", t["pass_text"], "400"),
        ("  Gemini API   : ready (google-genai / urllib REST)", t["text_secondary"], "400"),
        ("  Workspace    : PASS · Path Jail & Secret Scrubber active", t["pass_text"], "400"),
        ("  CAS + GO-Gate: PASS · expected_sha256 + .bak rollback", t["pass_text"], "400"),
        ("  P0 Ledger    : PASS (SHA-256 chain verified)", t["pass_text"], "400"),
        ("  Cloud Witness: disabled (opt-in Ed25519, 0 telemetry)", t["text_muted"], "400"),
        ("", t["text_secondary"], "400"),
        ("$ neon-studio killswitch status", t["accent"], "700"),
        ("  Killswitch [status]: posture=OPEN halted=False", t["pass_text"], "700"),
        ("$ neon-studio verify-ledger", t["accent"], "700"),
        ("  P0 Audit Ledger: OK (hash chain intact, 0 tampered)", t["pass_text"], "700"),
    ]
    lines_svg = []
    y = 90
    for txt, col, wt in term_lines:
        if txt:
            lines_svg.append(
                f'<text x="48" y="{y}" font-family=\'{FONT_MONO}\' font-size="12.5" font-weight="{wt}" fill="{col}">{escape(txt)}</text>'
            )
        y += 22

    guardrails = [
        ("Loopback & CSRF", "127.0.0.1", t["pass_fill"], t["pass_border"], t["pass_text"], "Strict Host/Origin allowlists with", "256-bit X-Neon-CSRF & CSP nonces."),
        ("Atomic CAS + GO-Gate", "SHA-256", t["accent_fill"], t["accent_border"], t["accent"], "Every edit enforces expected_sha256", "match + scoped GO + .bak rollback."),
        ("P0 Ledger & Witness", "CHAIN OK", t["pass_fill"], t["pass_border"], t["pass_text"], "OS-locked local SHA-256 hash chain;", "Ed25519 Cloud Witness opt-in only."),
    ]
    cards_svg = []
    cy = 78
    for title, tag, bf, bb, bt, l1, l2 in guardrails:
        cards_svg.append(
            f'<rect x="808" y="{cy}" width="308" height="86" rx="6" fill="{t["elevated"]}" stroke="{t["border"]}" stroke-width="1"/>'
            f'<text x="822" y="{cy + 24}" font-family=\'{FONT_SANS}\' font-size="13.5" font-weight="600" fill="{t["text_primary"]}">{escape(title)}</text>'
            + pill(1022, cy + 10, 82, 22, tag, bf, bb, bt, 11.5)
            + f'<text x="822" y="{cy + 48}" font-family=\'{FONT_SANS}\' font-size="12.5" fill="{t["text_secondary"]}">{escape(l1)}</text>'
            + f'<text x="822" y="{cy + 68}" font-family=\'{FONT_SANS}\' font-size="12.5" fill="{t["text_secondary"]}">{escape(l2)}</text>'
        )
        cy += 98

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 400" role="img" aria-label="Neon Studio verified CLI doctor, killswitch, and ledger verification output">
  <title>Neon Studio — Verified CLI Diagnostics &amp; Ledger Output</title>
  <desc>Swiss terminal frame showing neon-studio doctor, killswitch status, and verify-ledger output paired with fail-closed guardrails.</desc>
  <defs>{dot_grid_defs(pid, t)}</defs>

  <rect x="0.5" y="0.5" width="1159" height="399" rx="16" fill="{t["canvas"]}" stroke="{t["border"]}" stroke-width="1"/>
  <rect x="1" y="1" width="1158" height="398" rx="15" fill="url(#{pid})"/>

  <rect x="28" y="24" width="744" height="352" rx="12" fill="{t["surface"]}" stroke="{t["border"]}" stroke-width="1"/>
  <rect x="28" y="24" width="744" height="36" rx="12" fill="{t["elevated"]}"/>
  <rect x="28" y="48" width="744" height="12" fill="{t["elevated"]}"/>
  <line x1="28" y1="60" x2="772" y2="60" stroke="{t["border"]}" stroke-width="1"/>
  <text x="48" y="46" font-family='{FONT_MONO}' font-size="12" font-weight="600" fill="{t["text_primary"]}">neon-studio — local loopback harness (127.0.0.1:18955)</text>
  {pill(644, 31, 112, 22, "v0.3.0 · exit 0", t["pass_fill"], t["pass_border"], t["pass_text"], 11.5)}

  {"".join(lines_svg)}

  <rect x="792" y="24" width="340" height="352" rx="12" fill="{t["surface"]}" stroke="{t["border"]}" stroke-width="1"/>
  <rect x="792" y="24" width="340" height="36" rx="12" fill="{t["elevated"]}"/>
  <rect x="792" y="48" width="340" height="12" fill="{t["elevated"]}"/>
  <line x1="792" y1="60" x2="1132" y2="60" stroke="{t["border"]}" stroke-width="1"/>
  <text x="808" y="46" font-family='{FONT_SANS}' font-size="13.5" font-weight="600" fill="{t["text_primary"]}">Harness Guardrails</text>
  {pill(1018, 31, 98, 22, "fail-closed", t["accent_fill"], t["accent_border"], t["accent"], 11.5)}

  {"".join(cards_svg)}
</svg>
"""


def build_banner(theme_name: str) -> str:
    t = THEMES[theme_name]
    pid = f"dots-banner-{theme_name}"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1160 180" role="img" aria-label="Neon Studio">
  <title>Neon Studio</title>
  <desc>Fail-closed local Gemini coding harness — atomic CAS patches, GO-gates, secret scrubber, and 3-stage cross-review.</desc>
  <defs>{dot_grid_defs(pid, t)}</defs>
  <rect x="0.5" y="0.5" width="1159" height="179" rx="16" fill="{t["canvas"]}" stroke="{t["border"]}" stroke-width="1"/>
  <rect x="1" y="1" width="1158" height="178" rx="15" fill="url(#{pid})"/>

  {neon_mark(36, 44, 56, t)}
  <text x="110" y="72" font-family='{FONT_SANS}' font-size="26" font-weight="700" letter-spacing="-0.02em" fill="{t["text_primary"]}">Neon Studio</text>
  <text x="110" y="98" font-family='{FONT_SANS}' font-size="14" fill="{t["text_secondary"]}">Fail-closed local Gemini coding harness — atomic CAS patches, GO-gates &amp; 3-stage cross-review.</text>

  {pill(110, 118, 126, 24, "Python 3.10+", t["surface"], t["border"], t["text_primary"], 11.5)}
  {pill(244, 118, 158, 24, "127.0.0.1 · 0 telem", t["pass_fill"], t["pass_border"], t["pass_text"], 11.5)}
  {pill(410, 118, 122, 24, "CAS + GO-Gate", t["accent_fill"], t["accent_border"], t["accent"], 11.5)}

  <rect x="816" y="64" width="308" height="52" rx="12" fill="{t["surface"]}" stroke="{t["border"]}" stroke-width="1"/>
  <text x="836" y="94" font-family='{FONT_MONO}' font-size="12.5" font-weight="600" fill="{t["accent"]}">$</text>
  <text x="852" y="94" font-family='{FONT_MONO}' font-size="12.5" fill="{t["text_primary"]}">pip install neon-studio</text>
</svg>
"""


def build_badge(key: str, value: str, value_color: str, value_bg: str, key_w: int, val_w: int) -> str:
    total_w = key_w + val_w
    cid = f"r-neon-{key}"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="24" viewBox="0 0 {total_w} 24" role="img" aria-label="{escape(key)}: {escape(value)}">
  <title>{escape(key)}: {escape(value)}</title>
  <clipPath id="{cid}"><rect width="{total_w}" height="24" rx="6" fill="#fff"/></clipPath>
  <g clip-path="url(#{cid})">
    <rect width="{key_w}" height="24" fill="#161b22"/>
    <rect x="{key_w}" width="{val_w}" height="24" fill="{value_bg}"/>
    <line x1="{key_w}" y1="0" x2="{key_w}" y2="24" stroke="#30363d" stroke-width="1"/>
  </g>
  <rect x="0.5" y="0.5" width="{total_w - 1}" height="23" rx="5.5" fill="none" stroke="#30363d" stroke-width="1"/>
  <g font-family='{FONT_MONO}' font-size="11.5" font-weight="600" text-anchor="middle">
    <text x="{key_w / 2:.1f}" y="16" fill="#9198a1">{escape(key)}</text>
    <text x="{key_w + val_w / 2:.1f}" y="16" fill="{value_color}">{escape(value)}</text>
  </g>
</svg>
"""


def main() -> None:
    for theme in ("dark", "light"):
        (ASSETS_DIR / f"architecture-{theme}.svg").write_text(build_architecture(theme), encoding="utf-8")
        (ASSETS_DIR / f"demo-{theme}.svg").write_text(build_demo(theme), encoding="utf-8")
        (ASSETS_DIR / f"banner-{theme}.svg").write_text(build_banner(theme), encoding="utf-8")

    badges = {
        "badge-version.svg": ("version", "v0.3.0", "#a371f7", "#1c2128", 66, 62),
        "badge-python.svg": ("python", "3.10+ · 0 core deps", "#a371f7", "#1c2128", 60, 154),
        "badge-security.svg": ("network", "127.0.0.1 · 0 telemetry", "#3fb950", "#1c2128", 68, 178),
        "badge-platforms.svg": ("platforms", "win · macos · linux", "#f0f6fc", "#1c2128", 80, 158),
        "badge-license.svg": ("license", "MIT", "#a371f7", "#1c2128", 66, 44),
    }
    for fname, args in badges.items():
        (ASSETS_DIR / fname).write_text(build_badge(*args), encoding="utf-8")

    print("Generated all neon-studio Monograph SVG assets.")


if __name__ == "__main__":
    main()
